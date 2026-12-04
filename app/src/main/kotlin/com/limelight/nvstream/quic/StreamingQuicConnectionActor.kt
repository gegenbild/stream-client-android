package com.limelight.nvstream.quic

import com.limelight.LimeLog
import com.limelight.nvstream.quic.video.DirectDisplayFrameTrace
import com.limelight.nvstream.jni.ProtocolV1Bridge
import com.limelight.nvstream.quic.input.DirectDisplayInputCodec
import com.limelight.nvstream.quic.input.DirectDisplayKeyUpdate
import com.limelight.nvstream.quic.input.DirectDisplayInputSubmitResult
import com.limelight.nvstream.quic.input.DirectDisplayPointerButton
import com.limelight.nvstream.quic.input.DirectDisplayPointerUpdate
import com.limelight.nvstream.quic.input.DirectDisplayTouchPhase
import com.limelight.nvstream.quic.input.DirectDisplayTouchUpdate
import com.limelight.nvstream.quic.input.NativeDirectDisplayInputCodec
import com.limelight.nvstream.quic.transport.DirectInputSendConfig
import com.limelight.nvstream.quic.transport.DirectInputSenderTransition
import com.limelight.nvstream.quic.transport.VideoReceiveConfig
import com.limelight.nvstream.quic.transport.MediaReceiveGenerationConfig
import com.limelight.nvstream.quic.transport.NativeQuicTransport
import com.limelight.nvstream.quic.transport.OpusAudioReceiveConfig
import com.limelight.nvstream.quic.transport.OpusAudioReceiveLimits
import com.limelight.nvstream.quic.transport.QuicEarlyAdmissionAttempt
import com.limelight.nvstream.quic.transport.QuicNativeStatus
import com.limelight.nvstream.quic.transport.QuicTransport
import com.limelight.nvstream.quic.transport.QuicTransportConfig
import com.limelight.nvstream.quic.transport.QuicTransportEvent
import com.limelight.nvstream.quic.transport.QuicTransportListener
import com.limelight.nvstream.quic.transport.QuicTransportProfile
import com.limelight.nvstream.quic.transport.VideoReceiveLimits
import java.io.Closeable
import java.security.MessageDigest
import java.util.ArrayDeque
import java.util.Arrays
import com.limelight.nvstream.quic.transport.CursorEventQueue
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Creates one instance-owned transport for a connection actor.
 */
fun interface QuicTransportFactory {
    /**
     * Create a transport that delivers events to [listener].
     *
     * @param listener Short callback that transfers event ownership to the actor.
     * @return New, not-yet-started transport.
     */
    fun create(listener: QuicTransportListener): QuicTransport
}

/**
 * Cancellation boundary for one asynchronous Streaming Client Proof.
 */
fun interface StreamingProofCancellation {
    /**
     * Attempt to cancel the proof request.
     *
     * @return Whether cancellation won its terminal race.
     */
    fun cancel(): Boolean
}

/**
 * Schedules exporter-bound Streaming Client Proof work outside the connection actor.
 */
interface StreamingProofScheduler {
    /**
     * Submit one proof request.
     *
     * @param generation Connection generation.
     * @param binding Durable Host security binding.
     * @param exporter Exact regular TLS exporter.
     * @param admissionHash Exact canonical CLIENT_HELLO hash.
     * @param callbackExecutor Actor executor that owns completion handling.
     * @param callback Terminal proof completion.
     * @return Cancellation boundary.
     */
    fun submit(
        generation: Long,
        binding: HostSecurityBinding,
        exporter: ByteArray,
        admissionHash: ByteArray,
        callbackExecutor: Executor,
        callback: ClientProofCallback,
    ): StreamingProofCancellation

    /**
     * Cancel all outstanding proof requests stamped with [generation].
     *
     * @param generation Obsolete connection generation.
     * @return Number of requests whose cancellation won.
     */
    fun cancelGeneration(generation: Long): Int
}

/**
 * Adapts the process-wide [ClientProofWorkQueue] to a Streaming actor.
 *
 * @param queue Process-wide bounded Keystore worker.
 */
class ClientProofQueueScheduler(
    private val queue: ClientProofWorkQueue,
) : StreamingProofScheduler {
    override fun submit(
        generation: Long,
        binding: HostSecurityBinding,
        exporter: ByteArray,
        admissionHash: ByteArray,
        callbackExecutor: Executor,
        callback: ClientProofCallback,
    ): StreamingProofCancellation {
        val submission =
            queue.submitStreaming(
                generation,
                binding,
                exporter,
                admissionHash,
                callbackExecutor,
                callback,
            )
        return StreamingProofCancellation { submission.cancel() }
    }

    override fun cancelGeneration(generation: Long): Int = queue.cancelGeneration(generation)
}

/**
 * Owns canonical CLIENT_HELLO bytes and their exact proof binding.
 */
class StreamingAdmissionRequest internal constructor(
    requestBytes: ByteArray,
    admissionHash: ByteArray,
) : Closeable {
    private val request = requestBytes.clone()
    private val hash = admissionHash.clone()
    private val closed = AtomicBoolean(false)

    init {
        require(request.isNotEmpty()) {
            "requestBytes must not be empty"
        }
        ClientProofTranscript.requireLength(hash, 32, "admissionHash")
    }

    /**
     * Copy the canonical request envelope and payload.
     *
     * @return Independently owned request bytes.
     */
    @Synchronized
    fun copyRequestBytes(): ByteArray {
        check(!closed.get()) {
            "Streaming admission request is closed"
        }
        return request.clone()
    }

    /**
     * Copy the exact admission hash.
     *
     * @return Independently owned 32-byte digest.
     */
    @Synchronized
    fun copyAdmissionHash(): ByteArray {
        check(!closed.get()) {
            "Streaming admission request is closed"
        }
        return hash.clone()
    }

    /**
     * Overwrite retained request material. This operation is idempotent.
     */
    @Synchronized
    override fun close() {
        if (closed.compareAndSet(false, true)) {
            Arrays.fill(request, 0.toByte())
            Arrays.fill(hash, 0.toByte())
        }
    }
}

/** Validated physical order of the two successful Streaming admission responses. */
enum class StreamingAdmissionResponseOrder {
    /** Empty CLIENT_PROOF success precedes CLIENT_HELLO success. */
    PROOF_FIRST,

    /** Provisional CLIENT_HELLO success precedes later CLIENT_PROOF success. */
    HELLO_FIRST,
}

/** Shared-codec boundary used by a Streaming connection actor. */
interface StreamingAdmissionCodec {
    /**
     * Build a canonical CLIENT_HELLO and its SHA-256 proof binding.
     *
     * @param capabilityBits Defined Client capability bits.
     * @param softwareVersionUtf8 Canonical UTF-8 software-version bytes.
     * @return Secret-owning prepared request.
     */
    fun prepare(
        capabilityBits: Long,
        softwareVersionUtf8: ByteArray,
    ): StreamingAdmissionRequest

    /**
     * Prefix one canonical CLIENT_HELLO for the sole permitted 0-RTT write.
     *
     * @param admissionRequest Canonical correlation-2 CLIENT_HELLO.
     * @return Exact Control Lane preface followed by [admissionRequest].
     */
    fun assembleEarlyHello(admissionRequest: ByteArray): ByteArray

    /**
     * Assemble the proof-first stream-zero batch.
     *
     * @param scheme Durable credential scheme.
     * @param proofPayload Canonical Streaming CLIENT_PROOF payload.
     * @param admissionRequest Canonical CLIENT_HELLO envelope and payload.
     * @return Complete stream-zero first write.
     */
    fun assembleProofFirst(
        scheme: CredentialScheme,
        proofPayload: ByteArray,
        admissionRequest: ByteArray,
    ): ByteArray

    /**
     * Assemble only CLIENT_PROOF after native already staged the logical Early Hello.
     *
     * <p>The default derives the frame from the shared proof-first encoder, verifies its exact
     * admission suffix, and removes the Control preface plus CLIENT_HELLO. It never constructs a
     * second logical Hello send.
     *
     * @param scheme Durable credential scheme.
     * @param proofPayload Canonical Streaming CLIENT_PROOF payload.
     * @param admissionRequest Exact Early Hello request bound by the proof.
     * @return One preface-free correlation-1 CLIENT_PROOF frame.
     */
    fun assembleProofAfterEarlyHello(
        scheme: CredentialScheme,
        proofPayload: ByteArray,
        admissionRequest: ByteArray,
    ): ByteArray {
        val full = assembleProofFirst(scheme, proofPayload, admissionRequest)
        return try {
            val proofEnd = full.size - admissionRequest.size
            check(
                proofEnd > CONTROL_LANE_PREFACE_BYTES &&
                    full.copyOfRange(proofEnd, full.size).contentEquals(admissionRequest),
            ) {
                "proof-first encoder changed the bound CLIENT_HELLO"
            }
            full.copyOfRange(CONTROL_LANE_PREFACE_BYTES, proofEnd)
        } finally {
            Arrays.fill(full, 0.toByte())
        }
    }

    /**
     * Classify the exact first successful response envelope.
     *
     * @param responseEnvelope Exact 24-byte first response envelope.
     * @return Strictly validated physical admission response order.
     */
    fun classifyResponseFirstEnvelope(responseEnvelope: ByteArray): StreamingAdmissionResponseOrder

    /**
     * Decode the exact successful proof and CLIENT_HELLO response sequence.
     *
     * @param responseBytes Exact preface-free reverse stream bytes.
     * @return Validated admission response.
     */
    fun decodeResponse(responseBytes: ByteArray): StreamingAdmissionResponse

    companion object {
        /** Exact protocol-v1 reliable-lane preface size. */
        const val CONTROL_LANE_PREFACE_BYTES = 16
    }
}

/**
 * Production Streaming admission codec backed by moonlight-common-c.
 */
class NativeStreamingAdmissionCodec : StreamingAdmissionCodec {
    override fun prepare(
        capabilityBits: Long,
        softwareVersionUtf8: ByteArray,
    ): StreamingAdmissionRequest {
        val admission =
            ProtocolV1Bridge.encodeStreamingAdmission(
                capabilityBits,
                softwareVersionUtf8,
            )
        val hash = MessageDigest.getInstance("SHA-256").digest(admission)
        return try {
            StreamingAdmissionRequest(admission, hash)
        } finally {
            Arrays.fill(admission, 0.toByte())
            Arrays.fill(hash, 0.toByte())
        }
    }

    override fun assembleEarlyHello(admissionRequest: ByteArray): ByteArray = ProtocolV1Bridge.assembleEarlyStreamingHello(admissionRequest)

    override fun assembleProofFirst(
        scheme: CredentialScheme,
        proofPayload: ByteArray,
        admissionRequest: ByteArray,
    ): ByteArray =
        ProtocolV1Bridge.assembleProofFirstAdmission(
            ProtocolV1Bridge.PROFILE_STREAMING,
            scheme,
            proofPayload,
            admissionRequest,
        )

    override fun classifyResponseFirstEnvelope(responseEnvelope: ByteArray): StreamingAdmissionResponseOrder =
        when (ProtocolV1Bridge.classifyStreamingAdmissionFirstEnvelope(responseEnvelope)) {
            ProtocolV1Bridge.STREAMING_ADMISSION_FIRST_PROOF -> {
                StreamingAdmissionResponseOrder.PROOF_FIRST
            }

            ProtocolV1Bridge.STREAMING_ADMISSION_FIRST_HELLO -> {
                StreamingAdmissionResponseOrder.HELLO_FIRST
            }

            else -> {
                error("native Streaming response classifier returned an unknown value")
            }
        }

    override fun decodeResponse(responseBytes: ByteArray): StreamingAdmissionResponse =
        ProtocolV1Bridge.decodeStreamingAdmissionResponse(responseBytes)
}

/**
 * Canonical post-admission Control-frame codec used by a Streaming connection actor.
 *
 * <p>The adapter keeps wire framing out of the actor and makes JVM actor tests independent of
 * JNI. Implementations must return a newly owned complete frame and must not retain input arrays.
 */
interface StreamingControlCodec {
    /**
     * Encode one strict empty GET_HOST_INFO request.
     *
     * @param correlationId Client correlation ID greater than the reserved IDs 1 and 2.
     * @return Newly owned, preface-free GET_HOST_INFO request frame.
     */
    fun encodeGetHostInfoRequest(correlationId: Long): ByteArray

    /**
     * Encode one strict empty GET_DISPLAY_LIST request.
     *
     * @param correlationId Client correlation ID greater than the reserved IDs 1 and 2.
     * @return Newly owned, preface-free GET_DISPLAY_LIST request frame.
     */
    fun encodeGetDisplayListRequest(correlationId: Long): ByteArray

    fun encodePingRequest(correlationId: Long): ByteArray =
        ProtocolV1Bridge.encodePostReadyPingRequest(correlationId)

    /**
     * Encode one successful PING response that echoes the peer token.
     *
     * @param correlationId Correlation ID copied from the peer PING request.
     * @param token Raw token bytes, or an empty array when the request omitted a token.
     * @return Newly owned, preface-free PING response frame.
     */
    fun encodePingResponse(
        correlationId: Long,
        token: ByteArray,
    ): ByteArray

    /**
     * Encode one strict direct-display START_SESSION request.
     *
     * @param correlationId Client correlation ID greater than reserved IDs 1 and 2.
     * @param request Immutable validated session request.
     * @return Newly owned, preface-free START_SESSION request frame.
     */
    fun encodeStartSessionRequest(
        correlationId: Long,
        request: StartSessionRequest,
    ): ByteArray =
        ProtocolV1Bridge.encodePostReadyStartSessionRequest(
            correlationId,
            request,
        )

    /**
     * Encode one strict SESSION_READY request.
     *
     * @param correlationId Client correlation ID greater than reserved IDs 1 and 2.
     * @param request Immutable validated readiness request.
     * @return Newly owned, preface-free SESSION_READY request frame.
     */
    fun encodeSessionReadyRequest(
        correlationId: Long,
        request: SessionReadyRequest,
    ): ByteArray =
        ProtocolV1Bridge.encodePostReadySessionReadyRequest(
            correlationId,
            request,
        )

    /**
     * Encode one strict replacement preparation request.
     *
     * @param correlationId Client correlation ID greater than reserved IDs 1 and 2.
     * @param request Exact active predecessor and explicit successor request.
     * @return Newly owned, preface-free PREPARE_SESSION_REPLACEMENT frame.
     */
    fun encodePrepareSessionReplacementRequest(
        correlationId: Long,
        request: PrepareSessionReplacementRequest,
    ): ByteArray =
        ProtocolV1Bridge.encodePostReadyPrepareSessionReplacementRequest(
            correlationId,
            request,
        )

    /**
     * Decode one strict successful replacement preparation response.
     *
     * @param responseFrame Exact preface-free response envelope and payload.
     * @return Immutable prepared replacement and dormant successor proposal.
     */
    fun decodePrepareSessionReplacementResponse(responseFrame: ByteArray): PrepareSessionReplacementResponse =
        ProtocolV1Bridge.decodePostReadyPrepareSessionReplacementResponse(responseFrame)

    /**
     * Encode one strict replacement commit request.
     *
     * @param correlationId Client correlation ID greater than reserved IDs 1 and 2.
     * @param request Exact prepared transaction and successor readiness selection.
     * @return Newly owned, preface-free COMMIT_SESSION_REPLACEMENT frame.
     */
    fun encodeCommitSessionReplacementRequest(
        correlationId: Long,
        request: CommitSessionReplacementRequest,
    ): ByteArray =
        ProtocolV1Bridge.encodePostReadyCommitSessionReplacementRequest(
            correlationId,
            request,
        )

    /**
     * Encode one strict replacement cancellation request.
     *
     * @param correlationId Client correlation ID greater than reserved IDs 1 and 2.
     * @param request Exact prepared transaction identity triple.
     * @return Newly owned, preface-free CANCEL_SESSION_REPLACEMENT frame.
     */
    fun encodeCancelSessionReplacementRequest(
        correlationId: Long,
        request: CancelSessionReplacementRequest,
    ): ByteArray =
        ProtocolV1Bridge.encodePostReadyCancelSessionReplacementRequest(
            correlationId,
            request,
        )

    /**
     * Encode one strict REQUEST_IDR request.
     *
     * @param correlationId Client correlation ID greater than reserved IDs 1 and 2.
     * @param request Immutable validated Video-repair request.
     * @return Newly owned, preface-free REQUEST_IDR request frame.
     */
    fun encodeRequestIdrRequest(
        correlationId: Long,
        request: RequestIdrRequest,
    ): ByteArray =
        ProtocolV1Bridge.encodePostReadyRequestIdrRequest(
            correlationId,
            request,
        )

    /**
     * Decode one complete successful GET_HOST_INFO response.
     *
     * @param responseFrame Exact preface-free response envelope and payload.
     * @return Strict immutable Host information.
     */
    fun decodeHostInfoResponse(responseFrame: ByteArray): HostInfoResponse = ProtocolV1Bridge.decodePostReadyHostInfoResponse(responseFrame)

    /**
     * Decode one complete successful GET_DISPLAY_LIST response.
     *
     * @param responseFrame Exact preface-free response envelope and payload.
     * @return Strict immutable Display Catalog snapshot.
     */
    fun decodeGetDisplayListResponse(responseFrame: ByteArray): DisplayCatalogSnapshot

    /**
     * Decode one complete successful START_SESSION response.
     *
     * @param responseFrame Exact preface-free response envelope and payload.
     * @return Strict immutable Host session proposal.
     */
    fun decodeStartSessionResponse(responseFrame: ByteArray): StartSessionResponse =
        ProtocolV1Bridge.decodePostReadyStartSessionResponse(responseFrame)

    /**
     * Decode one complete successful REQUEST_IDR response.
     *
     * @param responseFrame Exact preface-free response envelope and payload.
     * @return Strict immutable Host repair selection.
     */
    fun decodeRequestIdrResponse(responseFrame: ByteArray): RequestIdrResponse =
        ProtocolV1Bridge.decodePostReadyRequestIdrResponse(responseFrame)
}

/**
 * Production post-admission Control codec backed by moonlight-common-c.
 */
class NativeStreamingControlCodec : StreamingControlCodec {
    override fun encodeGetHostInfoRequest(correlationId: Long): ByteArray =
        ProtocolV1Bridge.encodePostReadyGetHostInfoRequest(correlationId)

    override fun encodeGetDisplayListRequest(correlationId: Long): ByteArray =
        ProtocolV1Bridge.encodePostReadyGetDisplayListRequest(correlationId)

    override fun encodePingResponse(
        correlationId: Long,
        token: ByteArray,
    ): ByteArray =
        ProtocolV1Bridge.encodePostReadyPingResponse(
            correlationId,
            token,
        )

    override fun encodeStartSessionRequest(
        correlationId: Long,
        request: StartSessionRequest,
    ): ByteArray =
        ProtocolV1Bridge.encodePostReadyStartSessionRequest(
            correlationId,
            request,
        )

    override fun encodeSessionReadyRequest(
        correlationId: Long,
        request: SessionReadyRequest,
    ): ByteArray =
        ProtocolV1Bridge.encodePostReadySessionReadyRequest(
            correlationId,
            request,
        )

    override fun encodePrepareSessionReplacementRequest(
        correlationId: Long,
        request: PrepareSessionReplacementRequest,
    ): ByteArray =
        ProtocolV1Bridge.encodePostReadyPrepareSessionReplacementRequest(
            correlationId,
            request,
        )

    override fun decodePrepareSessionReplacementResponse(responseFrame: ByteArray): PrepareSessionReplacementResponse =
        ProtocolV1Bridge.decodePostReadyPrepareSessionReplacementResponse(responseFrame)

    override fun encodeCommitSessionReplacementRequest(
        correlationId: Long,
        request: CommitSessionReplacementRequest,
    ): ByteArray =
        ProtocolV1Bridge.encodePostReadyCommitSessionReplacementRequest(
            correlationId,
            request,
        )

    override fun encodeCancelSessionReplacementRequest(
        correlationId: Long,
        request: CancelSessionReplacementRequest,
    ): ByteArray =
        ProtocolV1Bridge.encodePostReadyCancelSessionReplacementRequest(
            correlationId,
            request,
        )

    override fun decodeHostInfoResponse(responseFrame: ByteArray): HostInfoResponse =
        ProtocolV1Bridge.decodePostReadyHostInfoResponse(responseFrame)

    override fun decodeGetDisplayListResponse(responseFrame: ByteArray): DisplayCatalogSnapshot =
        ProtocolV1Bridge.decodePostReadyGetDisplayListResponse(responseFrame)

    override fun decodeStartSessionResponse(responseFrame: ByteArray): StartSessionResponse =
        ProtocolV1Bridge.decodePostReadyStartSessionResponse(responseFrame)
}

/**
 * Atomic durable boundary for one authenticated Host authorization observation.
 */
fun interface ObservedAuthorizationUpdater {
    /**
     * Persist a current Host authorization snapshot without permitting unsigned rollback.
     *
     * @param hostId Exact authenticated 16-byte Host ID.
     * @param generation Nonzero unsigned authorization generation bits.
     * @param acl Defined Actor ACL permission bits.
     * @param visibility Owner-only or shared instance visibility.
     * @return Complete durable binding after the transaction commits.
     */
    fun update(
        hostId: ByteArray,
        generation: Long,
        acl: Long,
        visibility: Int,
    ): HostSecurityBinding
}

/**
 * Terminal failure categories exposed by a Streaming actor or its production session runtime.
 */
enum class StreamingConnectionFailure {
    /** The actor or native transport could not start. */
    START_FAILED,

    /** Native handshake material violated the pin or regular-exporter contract. */
    HANDSHAKE_FAILED,

    /** Keystore signing or proof encoding failed, timed out, or was rejected. */
    CLIENT_PROOF_FAILED,

    /** TLS did not complete before the connection-wide establishment deadline. */
    CONNECTION_TIMED_OUT,

    /** Stream-zero ordering, offsets, or response bytes violated protocol version 1. */
    PROTOCOL_FAILED,

    /** The two-second proof and admission deadline expired. */
    ADMISSION_TIMED_OUT,

    /** A streaming control request received no response within the liveness deadline. */
    CONTROL_TIMED_OUT,

    /** The native transport closed before an orderly control shutdown. */
    TRANSPORT_CLOSED,

    /** The bounded application callback mailbox could not retain another event. */
    CALLBACK_MAILBOX_OVERFLOW,

    /** Complete Video access units exceeded a bounded actor or runtime ownership budget. */
    MEDIA_PIPELINE_OVERFLOW,
}

/** Client-visible stage of one in-connection Stream Session replacement. */
enum class SessionReplacementStage {
    /** The Host is validating and reserving a dormant successor. */
    PREPARE,

    /** The prepared successor is crossing the irreversible Host commit point. */
    COMMIT,

    /** A dormant successor is being destroyed without changing its predecessor. */
    CANCEL,
}

/** Local pre-commit outcome that leaves the active predecessor usable. */
enum class SessionReplacementLocalFailureReason {
    /** The bounded Control sender rejected a not-yet-submitted replacement request. */
    CONTROL_SEND_REJECTED,

    /** The Client could not install the dormant successor receive generation. */
    MEDIA_RECEIVER_REJECTED,
}

/**
 * Published state or promoted control-stream data from a Streaming actor.
 */
sealed class StreamingConnectionEvent {
    class CursorUpdated(val generation: Long, val cursor: RemoteCursorUpdate) : StreamingConnectionEvent()

    /**
     * The transport is authenticated, admitted, and promoted.
     *
     * @property generation Process-local transport generation.
     * @property response Validated Host capability and limit snapshot.
     * @property negotiatedCapabilityBits Exact Client/Host capability intersection.
     * @property authenticatedRoute Exact network Route that authenticated this Host.
     */
    class Ready(
        val generation: Long,
        val response: StreamingAdmissionResponse,
        val negotiatedCapabilityBits: Long,
        val authenticatedRoute: StreamingRouteCoordinates,
    ) : StreamingConnectionEvent() {
        init {
            require(
                negotiatedCapabilityBits and
                    StreamingAdmissionResponse.CAPABILITY_MASK.inv() == 0L &&
                    negotiatedCapabilityBits and response.capabilityBits ==
                    negotiatedCapabilityBits,
            ) {
                "negotiatedCapabilityBits must be a defined subset of Host capabilities"
            }
        }
    }

    /**
     * Ordered application bytes received after Streaming admission.
     *
     * <p>[offset] is the absolute stream-zero offset, including the 122-byte admission response.
     * The retained bytes are private and [copyData] returns a new array on every call.
     *
     * @property generation Process-local transport generation.
     * @property offset Absolute stream-zero offset of the first retained byte.
     * @property fin Whether the Host closed its sending side after these bytes.
     * @constructor Defensively retain promoted control-stream bytes.
     * @param data Contiguous bytes beginning at [offset].
     */
    class ControlData internal constructor(
        val generation: Long,
        val offset: Long,
        data: ByteArray,
        val fin: Boolean,
    ) : StreamingConnectionEvent() {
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
    }

    /**
     * A successful GET_HOST_INFO response committed its authorization observation durably.
     *
     * @property generation Process-local transport generation.
     * @property response Strict authenticated Host information including request correlation.
     */
    class HostInfoUpdated(
        val generation: Long,
        val response: HostInfoResponse,
    ) : StreamingConnectionEvent()

    /**
     * One successful correlated GET_DISPLAY_LIST snapshot from the authenticated Host.
     *
     * @property generation Process-local transport generation.
     * @property snapshot Strict immutable Display Catalog snapshot.
     */
    class DisplayCatalogReceived(
        val generation: Long,
        val snapshot: DisplayCatalogSnapshot,
    ) : StreamingConnectionEvent()

    /**
     * One canonical non-success response to a correlated GET_DISPLAY_LIST request.
     *
     * @property generation Process-local transport generation.
     * @property correlationId Exact failed Client request correlation.
     * @property status Defined nonzero protocol-v1 status.
     */
    class DisplayCatalogRequestFailed(
        val generation: Long,
        val correlationId: Long,
        val status: ProtocolV1FailureStatus,
    ) : StreamingConnectionEvent()

    /**
     * One successful correlated direct-display START_SESSION response.
     *
     * @property generation Process-local transport generation.
     * @property request Exact opaque Display selection and catalog revision sent to the Host.
     * @property response Strict immutable Host session proposal.
     */
    class StartSessionSucceeded(
        val generation: Long,
        val request: StartSessionRequest,
        val response: StartSessionResponse,
    ) : StreamingConnectionEvent()

    /**
     * One canonical empty non-success response to a START_SESSION request.
     *
     * @property generation Process-local transport generation.
     * @property request Exact opaque Display selection and catalog revision sent to the Host.
     * @property correlationId Exact failed Client request correlation.
     * @property status Defined protocol-v1 failure status.
     */
    class StartSessionRequestFailed(
        val generation: Long,
        val request: StartSessionRequest,
        val correlationId: Long,
        val status: ProtocolV1FailureStatus,
    ) : StreamingConnectionEvent()

    /**
     * One successful empty SESSION_READY response.
     *
     * @property generation Process-local transport generation.
     * @property request Exact session identifiers and packet limits accepted by the Host.
     * @property correlationId Exact successful Client request correlation.
     */
    class SessionReadySucceeded(
        val generation: Long,
        val request: SessionReadyRequest,
        val correlationId: Long,
    ) : StreamingConnectionEvent()

    /**
     * One canonical empty non-success response to a SESSION_READY request.
     *
     * @property generation Process-local transport generation.
     * @property request Exact session identifiers and packet limits rejected by the Host.
     * @property correlationId Exact failed Client request correlation.
     * @property status Defined protocol-v1 failure status.
     */
    class SessionReadyRequestFailed(
        val generation: Long,
        val request: SessionReadyRequest,
        val correlationId: Long,
        val status: ProtocolV1FailureStatus,
    ) : StreamingConnectionEvent()

    /**
     * The Host prepared one dormant successor while the predecessor continues streaming.
     *
     * @property generation Process-local transport generation.
     * @property request Exact explicit successor Display and Video request.
     * @property response Strict prepared transaction and successor proposal.
     */
    class SessionReplacementPrepared(
        val generation: Long,
        val request: StartSessionRequest,
        val response: PrepareSessionReplacementResponse,
    ) : StreamingConnectionEvent()

    /**
     * The Host rejected replacement preparation without changing the predecessor.
     *
     * @property generation Process-local transport generation.
     * @property request Exact explicit successor request.
     * @property correlationId Exact failed preparation correlation.
     * @property status Defined status legal for replacement preparation.
     */
    class SessionReplacementPrepareRequestFailed(
        val generation: Long,
        val request: StartSessionRequest,
        val correlationId: Long,
        val status: ProtocolV1FailureStatus,
    ) : StreamingConnectionEvent()

    /**
     * The Host committed the successor and the predecessor can never be resumed.
     *
     * @property generation Process-local transport generation.
     * @property predecessor Exact retired predecessor proposal.
     * @property preparation Exact prepared transaction promoted by this commit.
     * @property request Exact successor receive limits accepted by the Host.
     * @property correlationId Exact successful commit correlation.
     * @property directInputReady Whether successor input became ready synchronously. False also
     * means input was not negotiated; [SessionReplacementInputReady] is published only for an
     * asynchronously retiring negotiated sender.
     */
    class SessionReplacementCommitted(
        val generation: Long,
        val predecessor: StartSessionResponse,
        val preparation: PrepareSessionReplacementResponse,
        val request: SessionReadyRequest,
        val correlationId: Long,
        val directInputReady: Boolean,
    ) : StreamingConnectionEvent()

    /**
     * The Host rejected commit before its irreversible point; the predecessor remains active.
     *
     * @property generation Process-local transport generation.
     * @property preparation Exact still-dormant successor transaction.
     * @property request Exact successor receive selection that was rejected.
     * @property correlationId Exact failed commit correlation.
     * @property status Defined status legal for replacement commit.
     */
    class SessionReplacementCommitRequestFailed(
        val generation: Long,
        val preparation: PrepareSessionReplacementResponse,
        val request: SessionReadyRequest,
        val correlationId: Long,
        val status: ProtocolV1FailureStatus,
    ) : StreamingConnectionEvent()

    /**
     * One dormant successor was cancelled without changing its predecessor.
     *
     * @property generation Process-local transport generation.
     * @property preparation Exact destroyed transaction.
     * @property correlationId Exact successful cancellation correlation.
     */
    class SessionReplacementCancelled(
        val generation: Long,
        val preparation: PrepareSessionReplacementResponse,
        val correlationId: Long,
    ) : StreamingConnectionEvent()

    /**
     * The Host rejected cancellation; the predecessor remains active and the successor expires.
     *
     * @property generation Process-local transport generation.
     * @property preparation Exact cancellation target.
     * @property correlationId Exact failed cancellation correlation.
     * @property status Defined status legal for replacement cancellation.
     */
    class SessionReplacementCancelRequestFailed(
        val generation: Long,
        val preparation: PrepareSessionReplacementResponse,
        val correlationId: Long,
        val status: ProtocolV1FailureStatus,
    ) : StreamingConnectionEvent()

    /**
     * A local fallible step rejected before Host commit, so the predecessor remains usable.
     *
     * @property generation Process-local transport generation.
     * @property stage Exact replacement stage that could not be submitted.
     * @property request Explicit successor request retained by the transaction.
     * @property correlationId Reserved correlation that never reached native Control submission.
     * @property reason Stable local rejection reason.
     */
    class SessionReplacementFailedLocally(
        val generation: Long,
        val stage: SessionReplacementStage,
        val request: StartSessionRequest,
        val correlationId: Long,
        val reason: SessionReplacementLocalFailureReason,
    ) : StreamingConnectionEvent()

    /**
     * The Client-side commit upper bound elapsed before commit submission.
     *
     * @property generation Process-local transport generation.
     * @property request Explicit successor request whose transaction expired.
     * @property preparation Exact expired Host preparation.
     */
    class SessionReplacementExpired(
        val generation: Long,
        val request: StartSessionRequest,
        val preparation: PrepareSessionReplacementResponse,
    ) : StreamingConnectionEvent()

    /**
     * Asynchronous Reliable Input Lane retirement exposed the committed successor sender.
     *
     * @property generation Process-local transport generation.
     * @property sessionWireId Exact active successor Stream Session wire identifier.
     */
    class SessionReplacementInputReady(
        val generation: Long,
        val sessionWireId: Long,
    ) : StreamingConnectionEvent()

    /**
     * One successful coalesced REQUEST_IDR response.
     *
     * @property generation Process-local transport generation.
     * @property request Exact active-session repair request.
     * @property response Strict Host repair selection.
     */
    class RequestIdrSucceeded(
        val generation: Long,
        val request: RequestIdrRequest,
        val response: RequestIdrResponse,
    ) : StreamingConnectionEvent()

    /**
     * One canonical empty non-success response to REQUEST_IDR.
     *
     * @property generation Process-local transport generation.
     * @property request Exact active-session repair request.
     * @property correlationId Exact failed Client request correlation.
     * @property status Defined protocol-v1 failure status.
     */
    class RequestIdrRequestFailed(
        val generation: Long,
        val request: RequestIdrRequest,
        val correlationId: Long,
        val status: ProtocolV1FailureStatus,
    ) : StreamingConnectionEvent()

    /**
     * One complete native-reassembled H.264 Annex-B access unit.
     *
     * <p>The bytes are privately retained and are overwritten if an owning runtime discards the
     * event. Media may be published only after the correlated SESSION_READY success.
     *
     * @property generation Process-local transport generation.
     * @property keyFrame Whether the complete frame is independently decodable.
     * @property frameId Nonzero Stream-Session-wide encoder-submission identifier.
     * @property codecConfigurationGeneration Exact active codec configuration generation.
     * @constructor Adopt one in-module, independently owned complete access unit.
     * @param accessUnit Nonempty H.264 Annex-B bytes.
     */
    class VideoAccessUnit internal constructor(
        val generation: Long,
        accessUnit: ByteArray,
        val keyFrame: Boolean,
        val frameId: Long,
        val codecConfigurationGeneration: Long,
    ) : StreamingConnectionEvent() {
        private var retainedAccessUnit = accessUnit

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
         * Transfer the sole access-unit owner to the in-module session runtime.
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
         * Overwrite retained bytes when this event cannot be published.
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
     * <p>The signed PCM values are privately retained and overwritten if an owning runtime
     * discards the event. Audio may be published only after the correlated SESSION_READY success.
     *
     * @property generation Process-local transport generation.
     * @property firstPcmSampleIndex First per-channel sample represented by this block.
     * @property recoveredPacketCount Number of packets reconstructed from parity.
     * @property concealedPacketCount Number of 5 ms intervals decoded with Opus PLC.
     * @constructor Adopt one independently owned fixed-profile PCM block.
     * @param interleavedPcm Exact 48 kHz signed stereo PCM values.
     */
    class AudioPcmBlock internal constructor(
        val generation: Long,
        interleavedPcm: ShortArray,
        val firstPcmSampleIndex: Long,
        val recoveredPacketCount: Int,
        val concealedPacketCount: Int,
    ) : StreamingConnectionEvent() {
        private var retainedPcm = interleavedPcm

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
         * Transfer the sole PCM owner to the in-module session runtime.
         *
         * @return Original PCM array, or empty after a prior transfer.
         */
        internal fun takeInterleavedPcm(): ShortArray =
            synchronized(this) {
                val owned = retainedPcm
                retainedPcm = ShortArray(0)
                owned
            }

        /** Overwrite retained PCM when this event cannot be published. */
        internal fun clearForDiscard() {
            synchronized(this) {
                Arrays.fill(retainedPcm, 0.toShort())
            }
        }
    }

    /**
     * One canonical Host-initiated PING request in the Host correlation namespace.
     *
     * @property generation Process-local transport generation.
     * @property correlationId Nonzero Host request correlation.
     * @constructor Defensively retain the optional PING token.
     * @param token Empty or 1-32 byte token to echo with [sendPingResponse].
     */
    class HostPingRequest internal constructor(
        val generation: Long,
        val correlationId: Long,
        token: ByteArray,
    ) : StreamingConnectionEvent() {
        private val retainedToken = token.clone()

        /**
         * Copy the token that must be echoed in the response.
         *
         * @return Independently owned token bytes.
         */
        fun copyToken(): ByteArray = retainedToken.clone()
    }

    /**
     * Both Control-stream directions and the native connection closed normally.
     *
     * @property generation Process-local transport generation.
     */
    class Closed(
        val generation: Long,
    ) : StreamingConnectionEvent()

    /**
     * The connection failed closed.
     *
     * @property generation Process-local transport generation.
     * @property reason Stable failure category.
     * @property cause Optional local diagnostic cause.
     */
    class Failed(
        val generation: Long,
        val reason: StreamingConnectionFailure,
        val cause: Throwable?,
    ) : StreamingConnectionEvent()
}

/**
 * Receives state or promoted control-stream data on the actor thread.
 */
fun interface StreamingConnectionListener {
    /**
     * Handle one actor event.
     *
     * @param event Ready state, ordered control data, graceful close, or terminal failure.
     */
    fun onEvent(event: StreamingConnectionEvent)
}

/**
 * Proof-first Kotlin connection actor for one authenticated Streaming transport.
 *
 * <p>All mutable protocol state is confined to one bounded executor. Native callbacks only copy
 * their event into this executor; Android Keystore work runs in [StreamingProofScheduler] and
 * returns to the same executor. The actor publishes [StreamingConnectionEvent.Ready] only after
 * exact Host pinning, a regular exporter-bound Client Proof, canonical CLIENT_HELLO success, and
 * native transport promotion. After promotion, contiguous non-early stream-zero bytes and FIN are
 * published as [StreamingConnectionEvent.ControlData] in absolute-offset order. Post-READY
 * requests are canonicalized by [StreamingControlCodec], admitted through a bounded send ledger,
 * and released only by their exact native send-completion tag.
 *
 * @param host Host route selected by discovery or user configuration.
 * @param port Host QUIC UDP port.
 * @param binding Durable cryptographic Host binding.
 * @param capabilityBits Defined Client capability bits.
 * @param softwareVersionUtf8 Canonical UTF-8 Artemis version bytes.
 * @param proofScheduler Process-wide bounded Keystore scheduler.
 * @param listener Ready, ordered control-data, graceful-close, or failure listener.
 * @param transportFactory Instance transport factory.
 * @param admissionCodec Shared protocol codec.
 * @param controlCodec Shared post-READY Control-frame codec.
 * @param inputCodec Shared direct-display input codec.
 * @param authorizationUpdater Atomic durable authorization-observation updater.
 * @param earlyTicketStore Process-owned volatile single-use ticket store.
 * @param actorQueueCapacity Maximum queued actor tasks.
 * @param connectionTimeoutMillis Deadline from start until a TLS handshake event is accepted.
 * @param admissionTimeoutMillis Deadline after TLS completion.
 * @param monotonicNanos Monotonic clock used to enforce prepared replacement lifetimes.
 */
internal class StreamingQuicConnectionActor
    @JvmOverloads
    constructor(
        private val host: String,
        private val port: Int,
        private val binding: HostSecurityBinding,
        private val capabilityBits: Long,
        softwareVersionUtf8: ByteArray,
        private val proofScheduler: StreamingProofScheduler,
        private val listener: StreamingConnectionListener,
        transportFactory: QuicTransportFactory =
            QuicTransportFactory { NativeQuicTransport(it) },
        private val admissionCodec: StreamingAdmissionCodec = NativeStreamingAdmissionCodec(),
        private val controlCodec: StreamingControlCodec = NativeStreamingControlCodec(),
        private val inputCodec: DirectDisplayInputCodec = NativeDirectDisplayInputCodec,
        private val authorizationUpdater: ObservedAuthorizationUpdater =
            unavailableAuthorizationUpdater,
        private val earlyTicketStore: EarlyAdmissionTicketStore =
            UnavailableEarlyAdmissionTicketStore,
        actorQueueCapacity: Int = DEFAULT_ACTOR_QUEUE_CAPACITY,
        private val connectionTimeoutMillis: Long = DEFAULT_CONNECTION_TIMEOUT_MILLIS,
        private val admissionTimeoutMillis: Long = DEFAULT_ADMISSION_TIMEOUT_MILLIS,
        threadFactory: ThreadFactory = ActorThreadFactory(),
        private val scheduler: ScheduledExecutorService = deadlineScheduler,
        private val monotonicNanos: () -> Long = { System.nanoTime() },
        private val offeredDisplayExtensions: Long = 0,
    ) : Closeable {
        private enum class State {
            NEW,
            CONNECTING,
            SIGNING,
            AWAITING_RESPONSE,
            READY,
            FAILED,
            CLOSED,
        }

        /**
         * Connection-local direct-display transaction state.
         */
        private enum class DirectSessionState {
            /** No Host session exists and START_SESSION may be sent. */
            IDLE,

            /** A START_SESSION response is outstanding. */
            START_PENDING,

            /** The Host accepted START_SESSION and awaits SESSION_READY. */
            STARTING,

            /** A SESSION_READY response is outstanding. */
            READY_PENDING,

            /** SESSION_READY succeeded and media may flow. */
            STREAMING,
        }

        /**
         * Connection-local ownership of one optional dormant successor transaction.
         */
        private enum class ReplacementState {
            /** No replacement request, prepared successor, or input transition exists. */
            IDLE,

            /** PREPARE_SESSION_REPLACEMENT has one outstanding response. */
            PREPARE_PENDING,

            /** The Host retains a dormant successor within its bounded commit lifetime. */
            PREPARED,

            /** COMMIT_SESSION_REPLACEMENT crossed the Client submission boundary. */
            COMMIT_PENDING,

            /** CANCEL_SESSION_REPLACEMENT has one outstanding response. */
            CANCEL_PENDING,

            /** Commit succeeded while the predecessor Reliable Input Lane retires. */
            COMMITTED_INPUT_RETIRING,
        }

        /** Actor interpretation of one native media callback's session wire identity. */
        private enum class MediaGenerationRole {
            /** Callback belongs to the currently visible predecessor or committed successor. */
            ACTIVE,

            /** Callback belongs to the dormant successor while commit is outstanding. */
            PREPARED,

            /** Callback was already queued when its native generation was retired or cancelled. */
            RETIRED,

            /** Callback names no generation ever owned by this actor. */
            UNKNOWN,
        }

        /**
         * Exact prepared transaction retained until commit, cancellation, or expiry.
         *
         * @property request Explicit successor request accepted by the Host.
         * @property response Exact Host transaction and dormant successor proposal.
         * @property preparedAtNanos Monotonic instant at successful response validation.
         * @property commitLifetimeNanos Host-provided relative commit lifetime.
         */
        private class PreparedReplacement(
            val request: StartSessionRequest,
            val response: PrepareSessionReplacementResponse,
            val preparedAtNanos: Long,
            val commitLifetimeNanos: Long,
        )

        /**
         * Coalesced decoder-repair transaction state.
         */
        private enum class VideoRecoveryState {
            /** No repair transaction or decoder refresh is outstanding. */
            IDLE,

            /** One REQUEST_IDR response is outstanding. */
            REQUEST_PENDING,

            /** An IDR was accepted locally before its REQUEST_IDR response arrived. */
            REQUEST_PENDING_IDR_ACCEPTED,

            /** REQUEST_IDR succeeded and the decoder has not yet accepted its IDR. */
            AWAITING_IDR,
        }

        /**
         * Winner of the single terminal lifecycle race, guarded by [terminalPublicationLock].
         */
        private enum class TerminalClaim {
            NONE,
            CALLER_CLOSE,
            FAILED,
            GRACEFUL_CLOSED,
        }

        /**
         * Terminal action atomically selected while processing one native Closed event.
         */
        private enum class NativeCloseDisposition {
            IGNORE,
            FAILED,
            GRACEFUL_CLOSED,
        }

        private sealed class OwnedTransportEvent {
            class Handshake(
                val exporter: ByteArray,
                val peerSpki: ByteArray,
                val resumed: Boolean,
            ) : OwnedTransportEvent()

            class ResumptionTicket(
                ticket: ByteArray,
            ) : OwnedTransportEvent() {
                private var retainedTicket = ticket

                /** Transfer the sole opaque ticket owner into the volatile store. */
                fun takeTicket(): ByteArray {
                    val owned = retainedTicket
                    retainedTicket = ByteArray(0)
                    return owned
                }

                /** Overwrite ticket bytes not transferred to the store. */
                fun clearTicket() {
                    Arrays.fill(retainedTicket, 0.toByte())
                }
            }

            class Data(
                val offset: Long,
                val bytes: ByteArray,
                val fin: Boolean,
                val early: Boolean,
            ) : OwnedTransportEvent()

            class Cursor(val record: SequencedCursorUpdate) : OwnedTransportEvent()

            class SendComplete(
                val tag: Long,
                val status: Int,
            ) : OwnedTransportEvent()

            class VideoAccessUnit(
                bytes: ByteArray,
                val sessionWireId: Long,
                val keyFrame: Boolean,
                val frameId: Long,
                val codecConfigurationGeneration: Long,
            ) : OwnedTransportEvent() {
                private var retainedBytes = bytes

                /** Exact original reservation released after actor processing. */
                val reservedByteCount = bytes.size

                /** Current owned byte count before transfer. */
                val size: Int
                    get() = retainedBytes.size

                /**
                 * Transfer the sole byte owner into a published connection event.
                 *
                 * @return Original access-unit array, or empty after a prior transfer.
                 */
                fun takeBytes(): ByteArray {
                    val owned = retainedBytes
                    retainedBytes = ByteArray(0)
                    return owned
                }

                /** Overwrite any bytes not transferred to the next owner. */
                fun clearBytes() {
                    Arrays.fill(retainedBytes, 0.toByte())
                }
            }

            class AudioPcmBlock(
                pcm: ShortArray,
                val sessionWireId: Long,
                val firstPcmSampleIndex: Long,
                val recoveredPacketCount: Int,
                val concealedPacketCount: Int,
            ) : OwnedTransportEvent() {
                private var retainedPcm = pcm

                /** Exact original byte reservation released after actor processing. */
                val reservedByteCount = Math.multiplyExact(pcm.size, Short.SIZE_BYTES)

                /** Transfer the sole PCM owner into a published connection event. */
                fun takeInterleavedPcm(): ShortArray {
                    val owned = retainedPcm
                    retainedPcm = ShortArray(0)
                    return owned
                }

                /** Overwrite PCM values not transferred to the next owner. */
                fun clearPcm() {
                    Arrays.fill(retainedPcm, 0.toShort())
                }
            }

            class VideoRecoveryRequired(
                val sessionWireId: Long,
            ) : OwnedTransportEvent()

            class DirectInputSenderReady(
                val sessionWireId: Long,
            ) : OwnedTransportEvent()

            class Closed(
                val status: Int,
                val appCode: Long,
            ) : OwnedTransportEvent()

            fun clear() {
                when (this) {
                    is Handshake -> {
                        Arrays.fill(exporter, 0.toByte())
                        Arrays.fill(peerSpki, 0.toByte())
                    }

                    is Data -> {
                        Arrays.fill(bytes, 0.toByte())
                    }

                    is ResumptionTicket -> {
                        clearTicket()
                    }

                    is VideoAccessUnit -> {
                        clearBytes()
                    }

                    is AudioPcmBlock -> {
                        clearPcm()
                    }

                    is Cursor,
                    is VideoRecoveryRequired,
                    is DirectInputSenderReady,
                    is SendComplete,
                    is Closed,
                    -> {
                        Unit
                    }
                }
            }
        }

        /**
         * One replaceable Audio slot submitted to the serialized actor executor.
         *
         * <p>A slot becomes immutable as soon as execution starts. While it remains queued, a newer PCM
         * block may replace it and move the same task to the executor tail, preserving the relative
         * order of every surviving transport event.
         *
         * @param initialEvent First PCM block owned by this slot.
         */
        private inner class AudioTransferTask(
            initialEvent: OwnedTransportEvent.AudioPcmBlock,
        ) : Runnable {
            /** Exact media generation charged for this task's lifetime. */
            val sessionWireId = initialEvent.sessionWireId

            @Volatile
            var executionStarted = false
            var retainedEvent: OwnedTransportEvent.AudioPcmBlock? = initialEvent

            override fun run() {
                executionStarted = true
                val event =
                    synchronized(audioTransferLock) {
                        val retained = retainedEvent ?: return
                        retainedEvent = null
                        retained
                    }
                try {
                    if (closeRequested.get()) {
                        closeOnActor()
                    } else {
                        handleAudioPcmBlock(event)
                    }
                } finally {
                    event.clear()
                    synchronized(audioTransferLock) {
                        check(pendingAudioTransferTasks.remove(this)) {
                            "Executing Audio transfer lost its ownership record"
                        }
                        releaseOwnedAudioBytes(event.reservedByteCount)
                    }
                }
            }
        }

        /**
         * One accepted logical Control-stream write retained until native completion or terminal
         * cleanup.
         *
         * @property tag Transport completion tag independent of protocol correlation IDs.
         * @property correlationId Protocol request correlation ID, or `null` for FIN.
         * @property expectedResponse Exact response decoder ownership, or `null` for a response/FIN.
         * @property bytes Complete encoded frame, empty only for FIN.
         * @property fin Whether this write closes the local Control-stream direction.
         */
        private class PendingOutboundSend(
            val tag: Long,
            val correlationId: Long?,
            val expectedResponse: PendingResponse?,
            val bytes: ByteArray,
            val fin: Boolean,
        )

        /**
         * Exact message-specific decoder ownership for one Client request correlation.
         */
        private sealed class PendingResponse(
            val messageType: Int,
        ) {
            /** Strict GET_HOST_INFO response expected for this correlation. */
            data object HostInfo : PendingResponse(ProtocolV1Bridge.MESSAGE_GET_HOST_INFO)

            /** Strict GET_DISPLAY_LIST response expected for this correlation. */
            class DisplayCatalog(val offered: Long) : PendingResponse(
                if (offered != 0L) DisplayCatalogExtensions.MESSAGE_TYPE else ProtocolV1Bridge.MESSAGE_GET_DISPLAY_LIST,
            )

            /**
             * Strict START_SESSION response expected for this correlation.
             *
             * @property request Exact immutable request used for compatibility checks.
             */
            class StartSession(
                val request: StartSessionRequest,
            ) : PendingResponse(ProtocolV1Bridge.MESSAGE_START_SESSION)

            /**
             * Strict empty SESSION_READY response expected for this correlation.
             *
             * @property request Exact immutable readiness request.
             */
            class SessionReady(
                val request: SessionReadyRequest,
            ) : PendingResponse(ProtocolV1Bridge.MESSAGE_SESSION_READY)

            /**
             * Strict PREPARE_SESSION_REPLACEMENT response expected for this correlation.
             *
             * @property request Exact predecessor and explicit successor request.
             */
            class PrepareReplacement(
                val request: PrepareSessionReplacementRequest,
            ) : PendingResponse(ProtocolV1Bridge.MESSAGE_PREPARE_SESSION_REPLACEMENT)

            /**
             * Strict empty COMMIT_SESSION_REPLACEMENT response expected for this correlation.
             *
             * @property predecessor Exact predecessor at request submission.
             * @property preparation Exact prepared Host transaction.
             * @property request Exact successor receive selection installed before submission.
             */
            class CommitReplacement(
                val predecessor: StartSessionResponse,
                val preparation: PrepareSessionReplacementResponse,
                val request: SessionReadyRequest,
            ) : PendingResponse(ProtocolV1Bridge.MESSAGE_COMMIT_SESSION_REPLACEMENT)

            /**
             * Strict empty CANCEL_SESSION_REPLACEMENT response expected for this correlation.
             *
             * @property preparation Exact dormant successor destroyed by this request.
             */
            class CancelReplacement(
                val preparation: PrepareSessionReplacementResponse,
            ) : PendingResponse(ProtocolV1Bridge.MESSAGE_CANCEL_SESSION_REPLACEMENT)

            /**
             * Strict REQUEST_IDR response expected for this correlation.
             *
             * @property request Exact coalesced repair request.
             */
            class RequestIdr(
                val request: RequestIdrRequest,
            ) : PendingResponse(ProtocolV1Bridge.MESSAGE_REQUEST_IDR)

            object Ping : PendingResponse(ProtocolV1Bridge.MESSAGE_PING)
        }

        private val softwareVersion = softwareVersionUtf8.clone()
        private val executor: ThreadPoolExecutor
        private val transportRef = AtomicReference<QuicTransport?>()
        private val startRequested = AtomicBoolean(false)
        private val closeRequested = AtomicBoolean(false)
        private val requestedCloseCode = AtomicLong(NORMAL_CLOSE_CODE)
        private val pendingOwnedVideoBytes = AtomicLong(0)
        private val pendingOwnedAudioBytes = AtomicLong(0)
        private val audioTransferLock = Any()
        private val pendingAudioTransferTasks = ArrayDeque<AudioTransferTask>()
        private val maximumPendingOwnedVideoBytes = AtomicLong(0)
        private val maximumAcceptedVideoAccessUnitBytes = AtomicLong(0)
        private val maximumPendingOwnedAudioBytes = AtomicLong(0)
        private val terminalPublicationLock = Any()
        private val transport: QuicTransport
        private var state = State.NEW
        private var terminalClaim = TerminalClaim.NONE

        @Volatile
        private var admission: StreamingAdmissionRequest? = null
        private var proofCancellation: StreamingProofCancellation? = null
        private var connectionTimeout: ScheduledFuture<*>? = null
        private var admissionTimeout: ScheduledFuture<*>? = null
        private var controlCheck: ScheduledFuture<*>? = null
        private var controlCheckGeneration = 0L
        private var lastControlReplyNanos = 0L
        private var controlStallStartNanos: Long? = null
        private val responseBytes = ByteArray(STREAMING_RESPONSE_BYTES)
        private var responseSize = 0
        private val earlyHelloResponseBytes = ByteArray(EARLY_HELLO_RESPONSE_BYTES)
        private var earlyHelloResponseSize = 0
        private var admissionResponseOrder: StreamingAdmissionResponseOrder? = null

        /** Whether the first response envelope began before the Client Proof was queued. */
        private var firstResponseEnvelopeStartedWhileSigning = false
        private var earlyHelloAttempted = false
        private var transportResumed = false
        private var pendingResumptionTicket: ByteArray? = null
        private var nextControlOffset = STREAMING_RESPONSE_BYTES.toLong()
        private var controlFinReceived = false
        private var controlAssembler: StreamingControlFrameAssembler? = null
        private var admittedHostCapabilities: Long? = null
        private var displayCatalogConfirmed = false
        private var negotiatedDisplayExtensions = 0L
        private var proofSendCompleted = false
        private val outboundSends = LinkedHashMap<Long, PendingOutboundSend>()
        private val pendingResponses = LinkedHashMap<Long, PendingResponse>()
        private val pendingHostPings = LinkedHashMap<Long, ByteArray>()
        private var hasHostRequestCorrelation = false
        private var lastHostRequestCorrelation = 0L
        private var pendingOutboundBytes = 0
        private var nextControlTag = FIRST_CONTROL_SEND_TAG
        private var nextCorrelationId = FIRST_CONTROL_CORRELATION_ID
        private var outboundApiReady = false
        private var negotiatedMaximumControlPayload = 0
        private var localFinRequested = false
        private var localFinSubmitted = false
        private var localFinCompleted = false
        private var outboundApiCallInProgress = false
        private var directSessionState = DirectSessionState.IDLE
        private var acceptedStartSession: StartSessionResponse? = null
        private var configuredSessionReadyRequest: SessionReadyRequest? = null
        private var directInputSenderReady = false
        private var nextInputSequence = FIRST_INPUT_SEQUENCE
        private val heldPointerButtons = mutableSetOf<DirectDisplayPointerButton>()
        private val commitButtonChanges = linkedMapOf<DirectDisplayPointerButton, DirectDisplayPointerUpdate.Button>()
        private val micSequence = java.util.concurrent.atomic.AtomicLong(FIRST_INPUT_SEQUENCE)
        private var microphoneStream: com.limelight.binding.audio.MicrophoneStream? = null
        private var microphoneSessionWireId = 0L
        private var replacementState = ReplacementState.IDLE
        private var preparedReplacement: PreparedReplacement? = null
        private var preparedSessionReadyRequest: SessionReadyRequest? = null
        private var preparedMediaReceiveGenerationInstalled = false
        private var replacementDeadline: ScheduledFuture<*>? = null
        private var preparedVideoRecoveryRequired = false
        private val cursorStates = mutableMapOf<Long, CursorChannelState>()
        private val retiredSessionWireIds = ArrayDeque<Long>()
        private var activeMaximumVideoAccessUnitBytes = 0
        private var activeVideoPipelineBytes = 0
        private var preparedVideoPipelineBytes = 0
        private var videoRecoveryState = VideoRecoveryState.IDLE
        private var videoRecoveryCorrelationId: Long? = null
        private var videoRecoveryReissueRequested = false
        private val deferredVideoAccessUnits =
            ArrayDeque<StreamingConnectionEvent.VideoAccessUnit>()
        private var deferredVideoBytes = 0
        private var maximumDeferredVideoBytes = 0
        private val deferredAudioPcmBlocks =
            ArrayDeque<StreamingConnectionEvent.AudioPcmBlock>()

        init {
            require(actorQueueCapacity in 1..MAX_ACTOR_QUEUE_CAPACITY) {
                "actorQueueCapacity must be between 1 and $MAX_ACTOR_QUEUE_CAPACITY"
            }
            require(connectionTimeoutMillis in 1..MAX_CONNECTION_TIMEOUT_MILLIS) {
                "connectionTimeoutMillis must be between 1 and $MAX_CONNECTION_TIMEOUT_MILLIS"
            }
            require(admissionTimeoutMillis in 1..MAX_ADMISSION_TIMEOUT_MILLIS) {
                "admissionTimeoutMillis must be between 1 and $MAX_ADMISSION_TIMEOUT_MILLIS"
            }
            executor =
                ThreadPoolExecutor(
                    1,
                    1,
                    0,
                    TimeUnit.MILLISECONDS,
                    CursorEventQueue(actorQueueCapacity),
                    threadFactory,
                    ThreadPoolExecutor.AbortPolicy(),
                )
            transport =
                transportFactory.create(
                    QuicTransportListener { event ->
                        transferTransportEvent(event)
                    },
                )
            transportRef.set(transport)
        }

        /**
         * Begin connection and proof admission exactly once.
         *
         * @return Whether the start command entered the bounded actor.
         */
        fun start(): Boolean {
            if (!startRequested.compareAndSet(false, true)) {
                return false
            }
            val submitted =
                submitActor {
                    startOnActor()
                }
            if (!submitted) {
                cancelOutsideActor()
            }
            return submitted
        }

        /**
         * Queue one strict empty GET_HOST_INFO request without blocking for native I/O.
         *
         * <p>The typed codec fixes both message type and payload. Acceptance reserves one of eight
         * logical sends and its encoded bytes until native completion; the correlation remains owned
         * by the strict Host-information response decoder.
         *
         * @return Newly allocated correlation ID, or `null` on lifecycle, codec, or budget rejection.
         */
        fun sendGetHostInfoRequest(): Long? {
            var encoded: ByteArray? = null
            var correlationId: Long? = null
            try {
                synchronized(terminalPublicationLock) {
                    if (outboundApiCallInProgress || !canAcceptOutboundLocked()) {
                        return null
                    }
                    outboundApiCallInProgress = true
                    try {
                        val allocatedCorrelationId = allocateCorrelationIdLocked() ?: return null
                        val frame =
                            try {
                                controlCodec.encodeGetHostInfoRequest(
                                    allocatedCorrelationId,
                                )
                            } catch (_: IllegalArgumentException) {
                                return null
                            } catch (_: IllegalStateException) {
                                return null
                            }
                        encoded = frame
                        if (!canAcceptOutboundLocked() ||
                            !reserveOutboundLocked(
                                frame,
                                allocatedCorrelationId,
                                PendingResponse.HostInfo,
                                fin = false,
                            )
                        ) {
                            return null
                        }
                        correlationId = allocatedCorrelationId
                        val tag = requireNotNull(outboundSends.values.lastOrNull()).tag
                        if (!submitActor { submitOutboundOnActor(tag) }) {
                            discardOutboundLocked(tag)
                            correlationId = null
                        } else {
                            encoded = null
                        }
                    } finally {
                        outboundApiCallInProgress = false
                    }
                }
            } finally {
                encoded?.let { Arrays.fill(it, 0.toByte()) }
            }
            return correlationId
        }

        /**
         * Queue one strict empty GET_DISPLAY_LIST request.
         *
         * <p>Only this typed boundary may reserve a Display Catalog correlation.
         *
         * @return Newly allocated correlation ID, or `null` on lifecycle or budget rejection.
         */
        fun sendGetDisplayListRequest(): Long? {
            var encoded: ByteArray? = null
            var correlationId: Long? = null
            try {
                synchronized(terminalPublicationLock) {
                    if (outboundApiCallInProgress || !canAcceptOutboundLocked()) {
                        return null
                    }
                    outboundApiCallInProgress = true
                    try {
                        val allocatedCorrelationId = allocateCorrelationIdLocked() ?: return null
                        val offered = offeredDisplayExtensions
                        val frame =
                            try {
                                if (offered == 0L) {
                                    controlCodec.encodeGetDisplayListRequest(allocatedCorrelationId)
                                } else {
                                    DisplayCatalogExtensions.encodeRequest(allocatedCorrelationId, offered)
                                }
                            } catch (_: IllegalArgumentException) {
                                return null
                            } catch (_: IllegalStateException) {
                                return null
                            }
                        encoded = frame
                        if (!canAcceptOutboundLocked() ||
                            !reserveOutboundLocked(
                                frame,
                                allocatedCorrelationId,
                                PendingResponse.DisplayCatalog(offered),
                                fin = false,
                            )
                        ) {
                            return null
                        }
                        correlationId = allocatedCorrelationId
                        val tag = requireNotNull(outboundSends.values.lastOrNull()).tag
                        if (!submitActor { submitOutboundOnActor(tag) }) {
                            discardOutboundLocked(tag)
                            correlationId = null
                        } else {
                            encoded = null
                        }
                    } finally {
                        outboundApiCallInProgress = false
                    }
                }
            } finally {
                encoded?.let { Arrays.fill(it, 0.toByte()) }
            }
            return correlationId
        }

        /**
         * Queue one strict direct-display START_SESSION request.
         *
         * <p>At most one direct-display session transaction exists on a connection. Only this typed
         * boundary can enter the START_SESSION response decoder and its request-dependent codec and
         * bitrate checks.
         *
         * @param request Immutable validated Display and Video request.
         * @return Newly allocated correlation ID, or `null` on state, lifecycle, or budget rejection.
         */
        fun sendStartSessionRequest(request: StartSessionRequest): Long? {
            var encoded: ByteArray? = null
            var correlationId: Long? = null
            try {
                synchronized(terminalPublicationLock) {
                    if (outboundApiCallInProgress ||
                        !canAcceptOutboundLocked() ||
                        directSessionState != DirectSessionState.IDLE
                    ) {
                        return null
                    }
                    outboundApiCallInProgress = true
                    try {
                        val allocatedCorrelationId = allocateCorrelationIdLocked() ?: return null
                        val frame =
                            try {
                                controlCodec.encodeStartSessionRequest(
                                    allocatedCorrelationId,
                                    request,
                                )
                            } catch (_: IllegalArgumentException) {
                                return null
                            } catch (_: IllegalStateException) {
                                return null
                            }
                        encoded = frame
                        val expectedResponse = PendingResponse.StartSession(request)
                        if (!canAcceptOutboundLocked() ||
                            !reserveOutboundLocked(
                                frame,
                                allocatedCorrelationId,
                                expectedResponse,
                                fin = false,
                            )
                        ) {
                            return null
                        }
                        directSessionState = DirectSessionState.START_PENDING
                        correlationId = allocatedCorrelationId
                        val tag = requireNotNull(outboundSends.values.lastOrNull()).tag
                        if (!submitActor { submitOutboundOnActor(tag) }) {
                            discardOutboundLocked(tag)
                            directSessionState = DirectSessionState.IDLE
                            correlationId = null
                        } else {
                            encoded = null
                        }
                    } finally {
                        outboundApiCallInProgress = false
                    }
                }
            } finally {
                encoded?.let { Arrays.fill(it, 0.toByte()) }
            }
            return correlationId
        }

        /**
         * Queue one strict SESSION_READY request for the accepted Host proposal.
         *
         * <p>The identifiers must match the preceding successful START_SESSION response and both
         * selected packet limits may only be lowered. Once native Media receive state is installed, a
         * Host error may be retried only with the exact same wire selection; changing any value
         * requires a new transport connection.
         *
         * @param request Immutable validated Client readiness selection.
         * @return Newly allocated correlation ID, or `null` on mismatch, state, lifecycle, or budget
         * rejection.
         */
        fun sendSessionReadyRequest(request: SessionReadyRequest): Long? {
            var encoded: ByteArray? = null
            var correlationId: Long? = null
            try {
                synchronized(terminalPublicationLock) {
                    val proposal = acceptedStartSession
                    if (outboundApiCallInProgress ||
                        !canAcceptOutboundLocked() ||
                        directSessionState != DirectSessionState.STARTING ||
                        proposal == null ||
                        !request.matches(proposal) ||
                        configuredSessionReadyRequest?.let {
                            !it.hasSameWireSelection(request)
                        } == true
                    ) {
                        return null
                    }
                    outboundApiCallInProgress = true
                    try {
                        val allocatedCorrelationId = allocateCorrelationIdLocked() ?: return null
                        val frame =
                            try {
                                controlCodec.encodeSessionReadyRequest(
                                    allocatedCorrelationId,
                                    request,
                                )
                            } catch (_: IllegalArgumentException) {
                                return null
                            } catch (_: IllegalStateException) {
                                return null
                            }
                        encoded = frame
                        if (!canAcceptOutboundLocked() ||
                            !reserveOutboundLocked(
                                frame,
                                allocatedCorrelationId,
                                PendingResponse.SessionReady(request),
                                fin = false,
                            )
                        ) {
                            return null
                        }
                        directSessionState = DirectSessionState.READY_PENDING
                        correlationId = allocatedCorrelationId
                        val tag = requireNotNull(outboundSends.values.lastOrNull()).tag
                        if (!submitActor { submitOutboundOnActor(tag) }) {
                            discardOutboundLocked(tag)
                            directSessionState = DirectSessionState.STARTING
                            correlationId = null
                        } else {
                            encoded = null
                        }
                    } finally {
                        outboundApiCallInProgress = false
                    }
                }
            } finally {
                encoded?.let { Arrays.fill(it, 0.toByte()) }
            }
            return correlationId
        }

        /**
         * Prepare one explicit dormant successor while the active session keeps streaming.
         *
         * <p>The actor derives the predecessor identifiers from its accepted active proposal. The
         * caller therefore cannot accidentally prepare against a stale or foreign session.
         *
         * @param successor Immutable explicit Display and Video request for the successor.
         * @return Newly allocated correlation ID, or `null` on state, lifecycle, codec, or budget
         * rejection.
         */
        fun prepareSessionReplacement(successor: StartSessionRequest): Long? {
            var encoded: ByteArray? = null
            var correlationId: Long? = null
            try {
                synchronized(terminalPublicationLock) {
                    val predecessor = acceptedStartSession
                    if (outboundApiCallInProgress ||
                        !canAcceptOutboundLocked() ||
                        directSessionState != DirectSessionState.STREAMING ||
                        replacementState != ReplacementState.IDLE ||
                        predecessor == null
                    ) {
                        return null
                    }
                    outboundApiCallInProgress = true
                    try {
                        val allocatedCorrelationId = allocateCorrelationIdLocked() ?: return null
                        val predecessorId = predecessor.copySessionId()
                        val request =
                            try {
                                PrepareSessionReplacementRequest(
                                    predecessorId,
                                    predecessor.sessionWireId,
                                    successor,
                                )
                            } finally {
                                Arrays.fill(predecessorId, 0.toByte())
                            }
                        val frame =
                            try {
                                controlCodec.encodePrepareSessionReplacementRequest(
                                    allocatedCorrelationId,
                                    request,
                                )
                            } catch (_: IllegalArgumentException) {
                                return null
                            } catch (_: IllegalStateException) {
                                return null
                            }
                        encoded = frame
                        if (!canAcceptOutboundLocked() ||
                            !reserveOutboundLocked(
                                frame,
                                allocatedCorrelationId,
                                PendingResponse.PrepareReplacement(request),
                                fin = false,
                            )
                        ) {
                            return null
                        }
                        replacementState = ReplacementState.PREPARE_PENDING
                        correlationId = allocatedCorrelationId
                        val tag = requireNotNull(outboundSends.values.lastOrNull()).tag
                        if (!submitActor { submitOutboundOnActor(tag) }) {
                            discardOutboundLocked(tag)
                            replacementState = ReplacementState.IDLE
                            correlationId = null
                        } else {
                            encoded = null
                        }
                    } finally {
                        outboundApiCallInProgress = false
                    }
                }
            } finally {
                encoded?.let { Arrays.fill(it, 0.toByte()) }
            }
            return correlationId
        }

        /**
         * Submit the exact successor receive selection at the irreversible Host commit boundary.
         *
         * <p>The actor derives every transaction and predecessor identifier. It installs a dormant
         * native receive generation before the Control write and fences predecessor input from this
         * submission until the Host response resolves the transaction.
         *
         * @param successor Immutable readiness selection matching the prepared Host proposal.
         * @return Newly allocated correlation ID, or `null` on mismatch, expiry, state, codec, or
         * bounded-send rejection.
         */
        fun commitSessionReplacement(successor: SessionReadyRequest): Long? {
            var encoded: ByteArray? = null
            var correlationId: Long? = null
            try {
                synchronized(terminalPublicationLock) {
                    val predecessor = acceptedStartSession
                    val prepared = preparedReplacement
                    if (outboundApiCallInProgress ||
                        !canAcceptOutboundLocked() ||
                        directSessionState != DirectSessionState.STREAMING ||
                        replacementState != ReplacementState.PREPARED ||
                        predecessor == null ||
                        prepared == null ||
                        replacementRemainingNanosLocked(prepared) <= 0L ||
                        !successor.matches(prepared.response.successor) ||
                        preparedSessionReadyRequest?.let {
                            !it.hasSameWireSelection(successor)
                        } == true ||
                        (
                            videoRecoveryState == VideoRecoveryState.REQUEST_PENDING ||
                                videoRecoveryState ==
                                VideoRecoveryState.REQUEST_PENDING_IDR_ACCEPTED
                        )
                    ) {
                        return null
                    }
                    outboundApiCallInProgress = true
                    try {
                        val allocatedCorrelationId = allocateCorrelationIdLocked() ?: return null
                        val replacementId = prepared.response.copyReplacementId()
                        val predecessorId = predecessor.copySessionId()
                        val request =
                            try {
                                CommitSessionReplacementRequest(
                                    replacementId,
                                    predecessorId,
                                    successor,
                                )
                            } finally {
                                Arrays.fill(replacementId, 0.toByte())
                                Arrays.fill(predecessorId, 0.toByte())
                            }
                        check(request.matches(predecessor, prepared.response)) {
                            "Derived replacement commit identities do not match actor ownership"
                        }
                        val frame =
                            try {
                                controlCodec.encodeCommitSessionReplacementRequest(
                                    allocatedCorrelationId,
                                    request,
                                )
                            } catch (_: IllegalArgumentException) {
                                return null
                            } catch (_: IllegalStateException) {
                                return null
                            }
                        encoded = frame
                        if (!canAcceptOutboundLocked() ||
                            !reserveOutboundLocked(
                                frame,
                                allocatedCorrelationId,
                                PendingResponse.CommitReplacement(
                                    predecessor,
                                    prepared.response,
                                    successor,
                                ),
                                fin = false,
                            )
                        ) {
                            return null
                        }
                        preparedSessionReadyRequest = successor
                        replacementState = ReplacementState.COMMIT_PENDING
                        cancelReplacementDeadlineLocked()
                        correlationId = allocatedCorrelationId
                        val tag = requireNotNull(outboundSends.values.lastOrNull()).tag
                        if (!submitActor { submitOutboundOnActor(tag) }) {
                            discardOutboundLocked(tag)
                            replacementState = ReplacementState.PREPARED
                            rearmReplacementDeadlineLocked(prepared)
                            correlationId = null
                        } else {
                            encoded = null
                        }
                    } finally {
                        outboundApiCallInProgress = false
                    }
                }
            } finally {
                encoded?.let { Arrays.fill(it, 0.toByte()) }
            }
            return correlationId
        }

        /**
         * Destroy the current dormant successor without exposing its opaque identifiers.
         *
         * @return Newly allocated cancellation correlation ID, or `null` when no live prepared
         * transaction can be cancelled.
         */
        fun cancelSessionReplacement(): Long? {
            var encoded: ByteArray? = null
            var correlationId: Long? = null
            try {
                synchronized(terminalPublicationLock) {
                    val predecessor = acceptedStartSession
                    val prepared = preparedReplacement
                    if (outboundApiCallInProgress ||
                        !canAcceptOutboundLocked() ||
                        directSessionState != DirectSessionState.STREAMING ||
                        replacementState != ReplacementState.PREPARED ||
                        predecessor == null ||
                        prepared == null ||
                        replacementRemainingNanosLocked(prepared) <= 0L
                    ) {
                        return null
                    }
                    outboundApiCallInProgress = true
                    try {
                        val allocatedCorrelationId = allocateCorrelationIdLocked() ?: return null
                        val replacementId = prepared.response.copyReplacementId()
                        val predecessorId = predecessor.copySessionId()
                        val successorId = prepared.response.successor.copySessionId()
                        val request =
                            try {
                                CancelSessionReplacementRequest(
                                    replacementId,
                                    predecessorId,
                                    successorId,
                                )
                            } finally {
                                Arrays.fill(replacementId, 0.toByte())
                                Arrays.fill(predecessorId, 0.toByte())
                                Arrays.fill(successorId, 0.toByte())
                            }
                        check(request.matches(predecessor, prepared.response)) {
                            "Derived replacement cancellation identities do not match actor ownership"
                        }
                        val frame =
                            try {
                                controlCodec.encodeCancelSessionReplacementRequest(
                                    allocatedCorrelationId,
                                    request,
                                )
                            } catch (_: IllegalArgumentException) {
                                return null
                            } catch (_: IllegalStateException) {
                                return null
                            }
                        encoded = frame
                        if (!canAcceptOutboundLocked() ||
                            !reserveOutboundLocked(
                                frame,
                                allocatedCorrelationId,
                                PendingResponse.CancelReplacement(prepared.response),
                                fin = false,
                            )
                        ) {
                            return null
                        }
                        replacementState = ReplacementState.CANCEL_PENDING
                        cancelReplacementDeadlineLocked()
                        correlationId = allocatedCorrelationId
                        val tag = requireNotNull(outboundSends.values.lastOrNull()).tag
                        if (!submitActor { submitOutboundOnActor(tag) }) {
                            discardOutboundLocked(tag)
                            replacementState = ReplacementState.PREPARED
                            rearmReplacementDeadlineLocked(prepared)
                            correlationId = null
                        } else {
                            encoded = null
                        }
                    } finally {
                        outboundApiCallInProgress = false
                    }
                }
            } finally {
                encoded?.let { Arrays.fill(it, 0.toByte()) }
            }
            return correlationId
        }

        /**
         * Submit one physical-keyboard edge through the exact active direct-display input sender.
         *
         * <p>Keyboard edges are reliable and share the touch input sequence space. Any native
         * rejection fails the connection closed rather than leaving Host key state ambiguous.
         *
         * @param update Immutable USB HID edge and post-edge modifier snapshot.
         * @return Exact transport disposition.
         */
        fun sendDirectDisplayKey(update: DirectDisplayKeyUpdate): DirectDisplayInputSubmitResult {
            var fatalFailure = false
            val result =
                synchronized(terminalPublicationLock) {
                    if (terminalClaim != TerminalClaim.NONE ||
                        closeRequested.get() ||
                        state != State.READY ||
                        directSessionState != DirectSessionState.STREAMING ||
                        replacementState == ReplacementState.COMMIT_PENDING ||
                        !directInputSenderReady ||
                        !isCapabilityNegotiated(
                            StreamingAdmissionResponse.CAPABILITY_PHYSICAL_KEYBOARD,
                        )
                    ) {
                        return@synchronized DirectDisplayInputSubmitResult.NOT_READY
                    }
                    val sequence = nextInputSequence
                    val encoded =
                        try {
                            inputCodec.encodeReliableKeyEdge(sequence, update)
                        } catch (_: IllegalArgumentException) {
                            fatalFailure = true
                            return@synchronized DirectDisplayInputSubmitResult.FAILED
                        } catch (_: IllegalStateException) {
                            fatalFailure = true
                            return@synchronized DirectDisplayInputSubmitResult.FAILED
                        }
                    try {
                        if (transport.sendDirectInputReliable(encoded)) {
                            nextInputSequence = incrementInputSequence(sequence)
                            DirectDisplayInputSubmitResult.ACCEPTED
                        } else {
                            fatalFailure = true
                            DirectDisplayInputSubmitResult.FAILED
                        }
                    } finally {
                        Arrays.fill(encoded, 0.toByte())
                    }
                }
            if (fatalFailure) {
                requestClose(RESOURCE_LIMIT_CODE)
            }
            return result
        }

        /**
         * Submit one pointer update through the exact active input sender.
         *
         * <p>Absolute moves use the coalescible real-time DATAGRAM lane. Captured moves, button edges and scroll
         * updates use the reliable lane and fail the connection closed on native rejection. All
         * pointer updates share the same nonzero unsigned 32-bit input sequence.
         *
         * @param update Immutable normalized pointer update.
         * @return Exact transport disposition.
         */
        fun sendDirectDisplayPointer(update: DirectDisplayPointerUpdate): DirectDisplayInputSubmitResult {
            val result =
                synchronized(terminalPublicationLock) {
                    val proposal = acceptedStartSession
                    if (terminalClaim != TerminalClaim.NONE ||
                        closeRequested.get() ||
                        state != State.READY ||
                        directSessionState != DirectSessionState.STREAMING ||
                        !directInputSenderReady ||
                        proposal == null ||
                        (update is DirectDisplayPointerUpdate.Button &&
                            update.sessionWireId != null && update.sessionWireId != proposal.sessionWireId) ||
                        !isCapabilityNegotiated(
                            StreamingAdmissionResponse.CAPABILITY_POINTER_INPUT,
                        ) ||
                        (update is DirectDisplayPointerUpdate.ViewDelta &&
                            negotiatedDisplayExtensions and DisplayCatalogSnapshot.EXT_VIEW_POINTER_DELTA == 0L) ||
                        (update.position == null &&
                            negotiatedDisplayExtensions and DisplayCatalogSnapshot.EXT_CAPTURED_POINTER == 0L) ||
                        (
                            update is DirectDisplayPointerUpdate.Scroll &&
                                !isCapabilityNegotiated(
                                    StreamingAdmissionResponse.CAPABILITY_POINTER_SCROLL,
                                )
                        )
                    ) {
                        return@synchronized DirectDisplayInputSubmitResult.NOT_READY
                    }
                    if (replacementState == ReplacementState.COMMIT_PENDING) {
                        if (update !is DirectDisplayPointerUpdate.Button) return@synchronized DirectDisplayInputSubmitResult.NOT_READY
                        // The predecessor may survive. Keep only the physical state difference
                        // for each button; an entire click during the fence is never replayed.
                        commitButtonChanges.remove(update.button)
                        if (update.pressed != (update.button in heldPointerButtons)) {
                            commitButtonChanges[update.button] = update
                        }
                        return@synchronized DirectDisplayInputSubmitResult.DEFERRED_BUTTON
                    }
                    sendPointerLocked(proposal.sessionWireId, update)
                }
            if (result == DirectDisplayInputSubmitResult.FAILED) requestClose(RESOURCE_LIMIT_CODE)
            return result
        }

        private fun sendPointerLocked(wire: Long, update: DirectDisplayPointerUpdate): DirectDisplayInputSubmitResult {
            val sequence = nextInputSequence
            val frame = try {
                when (update) {
                    is DirectDisplayPointerUpdate.Move -> inputCodec.encodePointerMoveDatagram(wire, sequence, update.position)
                    is DirectDisplayPointerUpdate.Delta -> inputCodec.encodePointerDelta(sequence, update)
                    is DirectDisplayPointerUpdate.ViewDelta -> inputCodec.encodeViewPointerDelta(sequence, update)
                    is DirectDisplayPointerUpdate.Button -> inputCodec.encodeReliablePointerButton(sequence, update)
                    is DirectDisplayPointerUpdate.Scroll -> inputCodec.encodeReliablePointerScroll(sequence, update)
                }
            } catch (_: IllegalArgumentException) {
                return DirectDisplayInputSubmitResult.FAILED
            } catch (_: IllegalStateException) {
                return DirectDisplayInputSubmitResult.FAILED
            }
            try {
                if (update is DirectDisplayPointerUpdate.Move) {
                    if (!transport.sendDirectInputDatagram(frame)) return DirectDisplayInputSubmitResult.DROPPED
                } else if (!transport.sendDirectInputReliable(frame)) {
                    return DirectDisplayInputSubmitResult.FAILED
                }
                if (update is DirectDisplayPointerUpdate.Button) {
                    if (update.pressed) heldPointerButtons.add(update.button) else heldPointerButtons.remove(update.button)
                }
                nextInputSequence = incrementInputSequence(sequence)
                return DirectDisplayInputSubmitResult.ACCEPTED
            } finally {
                Arrays.fill(frame, 0.toByte())
            }
        }

        /** Restore the predecessor's held buttons before any input producer sees the fence reopen. */
        private fun restoreCommitButtonsLocked(predecessor: StartSessionResponse) {
            check(acceptedStartSession === predecessor)
            for (update in commitButtonChanges.values) {
                check(sendPointerLocked(predecessor.sessionWireId, update) == DirectDisplayInputSubmitResult.ACCEPTED) {
                    "Could not restore predecessor pointer buttons after replacement rollback"
                }
            }
            commitButtonChanges.clear()
        }

        /**
         * Submit one touch update through the exact active direct-display input sender.
         *
         * <p>Reliable lifecycle edges are never silently dropped. A native rejection of DOWN, UP, or
         * CANCEL fails the connection closed. MOVE is coalescible and may report [DirectDisplayInputSubmitResult.DROPPED]
         * without affecting a later state. Both lanes allocate from one nonzero unsigned 32-bit
         * sequence space.
         *
         * @param update Immutable canonical touch update.
         * @return Exact transport disposition.
         */
        fun sendDirectDisplayTouch(update: DirectDisplayTouchUpdate): DirectDisplayInputSubmitResult {
            var fatalFailure = false
            val result =
                synchronized(terminalPublicationLock) {
                    val proposal = acceptedStartSession
                    if (terminalClaim != TerminalClaim.NONE ||
                        closeRequested.get() ||
                        state != State.READY ||
                        directSessionState != DirectSessionState.STREAMING ||
                        replacementState == ReplacementState.COMMIT_PENDING ||
                        !directInputSenderReady ||
                        proposal == null
                    ) {
                        return@synchronized DirectDisplayInputSubmitResult.NOT_READY
                    }
                    val sequence = nextInputSequence
                    val encoded =
                        try {
                            if (update.phase == DirectDisplayTouchPhase.MOVE) {
                                inputCodec.encodeTouchMoveDatagram(
                                    proposal.sessionWireId,
                                    sequence,
                                    update.contact,
                                )
                            } else {
                                inputCodec.encodeReliableTouchEdge(sequence, update)
                            }
                        } catch (_: IllegalArgumentException) {
                            fatalFailure = true
                            return@synchronized DirectDisplayInputSubmitResult.FAILED
                        } catch (_: IllegalStateException) {
                            fatalFailure = true
                            return@synchronized DirectDisplayInputSubmitResult.FAILED
                        }
                    try {
                        val accepted =
                            if (update.phase == DirectDisplayTouchPhase.MOVE) {
                                transport.sendDirectInputDatagram(encoded)
                            } else {
                                transport.sendDirectInputReliable(encoded)
                            }
                        if (accepted) {
                            nextInputSequence = incrementInputSequence(sequence)
                            DirectDisplayInputSubmitResult.ACCEPTED
                        } else if (update.phase == DirectDisplayTouchPhase.MOVE) {
                            DirectDisplayInputSubmitResult.DROPPED
                        } else {
                            fatalFailure = true
                            DirectDisplayInputSubmitResult.FAILED
                        }
                    } finally {
                        Arrays.fill(encoded, 0.toByte())
                    }
                }
            if (fatalFailure) {
                requestClose(RESOURCE_LIMIT_CODE)
            }
            return result
        }

        /**
         * Queue or join one coalesced IDR repair request for the active direct-display session.
         *
         * <p>The request deliberately claims no decoder anchor and therefore sends
         * `highestCompleteVideoFrame = 0`. Calls made while the response or its promised IDR is
         * pending or awaiting decoder confirmation return the existing correlation without consuming
         * another Control send.
         *
         * @return New or already-outstanding correlation ID, or `null` on state, lifecycle, codec, or
         * bounded-send rejection.
         */
        fun requestIdr(): Long? = requestIdr(reissueIfAwaiting = false)

        /**
         * Request a new IDR after independently proving that the preceding promise is insufficient.
         *
         * <p>Native loss after a completed key frame and decoder rejection of a received key frame are
         * fresh recovery demands. If the prior response is still pending after its key frame was
         * submitted, this queues exactly one reissue for response completion.
         *
         * @return New, queued, or already-pending correlation ID, or `null` on rejection.
         */
        fun requestFreshIdr(): Long? = requestIdr(reissueIfAwaiting = true)

        /**
         * Queue or join one IDR repair request with explicit awaiting-promise replacement policy.
         *
         * @param reissueIfAwaiting Whether proven fresh damage may replace an answered request.
         * @return New, queued, or already-pending correlation ID, or `null` on rejection.
         */
        private fun requestIdr(reissueIfAwaiting: Boolean): Long? {
            var encoded: ByteArray? = null
            var correlationId: Long? = null
            try {
                synchronized(terminalPublicationLock) {
                    videoRecoveryCorrelationId?.let { existing ->
                        if (videoRecoveryState == VideoRecoveryState.REQUEST_PENDING) {
                            if (reissueIfAwaiting) {
                                videoRecoveryReissueRequested = true
                            }
                            return existing
                        }
                        if (
                            videoRecoveryState ==
                            VideoRecoveryState.REQUEST_PENDING_IDR_ACCEPTED
                        ) {
                            if (reissueIfAwaiting) {
                                videoRecoveryReissueRequested = true
                            }
                            return existing
                        }
                        if (
                            videoRecoveryState ==
                            VideoRecoveryState.AWAITING_IDR &&
                            !reissueIfAwaiting
                        ) {
                            return existing
                        }
                    }
                    val proposal = acceptedStartSession
                    if (outboundApiCallInProgress ||
                        !canAcceptOutboundLocked() ||
                        replacementState == ReplacementState.COMMIT_PENDING ||
                        (
                            directSessionState != DirectSessionState.READY_PENDING &&
                                directSessionState != DirectSessionState.STREAMING
                        ) ||
                        proposal == null ||
                        !proposal.video.codec.supportsDirectDisplayProfile(proposal.video.profile) ||
                        (
                            videoRecoveryState != VideoRecoveryState.IDLE &&
                                videoRecoveryState != VideoRecoveryState.AWAITING_IDR
                        )
                    ) {
                        return null
                    }
                    outboundApiCallInProgress = true
                    try {
                        val allocatedCorrelationId = allocateCorrelationIdLocked() ?: return null
                        val sessionId = proposal.copySessionId()
                        val request =
                            try {
                                RequestIdrRequest(
                                    sessionId,
                                    highestCompleteVideoFrame = 0,
                                    preferredRepair = QuicVideoRepair.IDR,
                                )
                            } finally {
                                Arrays.fill(sessionId, 0.toByte())
                            }
                        val frame =
                            try {
                                controlCodec.encodeRequestIdrRequest(
                                    allocatedCorrelationId,
                                    request,
                                )
                            } catch (_: IllegalArgumentException) {
                                return null
                            } catch (_: IllegalStateException) {
                                return null
                            }
                        encoded = frame
                        val expectedResponse = PendingResponse.RequestIdr(request)
                        if (!canAcceptOutboundLocked() ||
                            !reserveOutboundLocked(
                                frame,
                                allocatedCorrelationId,
                                expectedResponse,
                                fin = false,
                            )
                        ) {
                            return null
                        }
                        videoRecoveryState = VideoRecoveryState.REQUEST_PENDING
                        videoRecoveryCorrelationId = allocatedCorrelationId
                        videoRecoveryReissueRequested = false
                        correlationId = allocatedCorrelationId
                        val tag = requireNotNull(outboundSends.values.lastOrNull()).tag
                        if (!submitActor { submitOutboundOnActor(tag) }) {
                            discardOutboundLocked(tag)
                            videoRecoveryState = VideoRecoveryState.IDLE
                            videoRecoveryCorrelationId = null
                            videoRecoveryReissueRequested = false
                            correlationId = null
                        } else {
                            DirectDisplayFrameTrace.forSession(transport.generation, proposal.sessionWireId)
                                ?.record("idr", request.highestCompleteVideoFrame)
                            encoded = null
                        }
                    } finally {
                        outboundApiCallInProgress = false
                    }
                }
            } finally {
                encoded?.let { Arrays.fill(it, 0.toByte()) }
            }
            return correlationId
        }

        /**
         * Confirm that the decoder accepted an independently decodable repair frame.
         *
         * <p>A key frame may beat its reliable REQUEST_IDR success response. That race remains
         * coalesced until the response is consumed, then returns directly to idle.
         *
         * @param frameId Positive protocol-v1 frame identifier accepted by the decoder.
         * @return Whether an outstanding repair transaction consumed this confirmation.
         */
        fun confirmVideoRecovery(frameId: Long): Boolean {
            if (frameId !in 1..RequestIdrRequest.MAXIMUM_VIDEO_FRAME_ID) {
                return false
            }
            synchronized(terminalPublicationLock) {
                if (terminalClaim != TerminalClaim.NONE ||
                    closeRequested.get() ||
                    directSessionState != DirectSessionState.STREAMING
                ) {
                    return false
                }
                return when (videoRecoveryState) {
                    VideoRecoveryState.REQUEST_PENDING -> {
                        videoRecoveryState =
                            VideoRecoveryState.REQUEST_PENDING_IDR_ACCEPTED
                        true
                    }

                    VideoRecoveryState.REQUEST_PENDING_IDR_ACCEPTED -> {
                        true
                    }

                    VideoRecoveryState.AWAITING_IDR -> {
                        videoRecoveryState = VideoRecoveryState.IDLE
                        videoRecoveryCorrelationId = null
                        videoRecoveryReissueRequested = false
                        true
                    }

                    VideoRecoveryState.IDLE -> {
                        false
                    }
                }
            }
        }

        /**
         * Queue one canonical successful PING response without exposing a general response builder.
         *
         * @param correlationId Correlation ID copied from a post-READY peer PING request.
         * @param token Raw 0-32 byte peer token. It is copied before this method returns.
         * @return Whether the bounded actor and negotiated Host payload limit accepted the response.
         */
        fun sendPingResponse(
            correlationId: Long,
            token: ByteArray,
        ): Boolean {
            val tokenCopy = token.clone()
            var encoded: ByteArray? = null
            var accepted = false
            try {
                synchronized(terminalPublicationLock) {
                    if (outboundApiCallInProgress || !canAcceptOutboundLocked()) {
                        return false
                    }
                    val expectedToken = pendingHostPings[correlationId] ?: return false
                    if (!MessageDigest.isEqual(expectedToken, tokenCopy)) {
                        return false
                    }
                    outboundApiCallInProgress = true
                    try {
                        val frame =
                            try {
                                controlCodec.encodePingResponse(correlationId, tokenCopy)
                            } catch (_: IllegalArgumentException) {
                                return false
                            } catch (_: IllegalStateException) {
                                return false
                            }
                        encoded = frame
                        if (!canAcceptOutboundLocked() ||
                            !reserveOutboundLocked(
                                frame,
                                correlationId,
                                expectedResponse = null,
                                fin = false,
                            )
                        ) {
                            return false
                        }
                        val tag = requireNotNull(outboundSends.values.lastOrNull()).tag
                        if (!submitActor { submitOutboundOnActor(tag) }) {
                            discardOutboundLocked(tag)
                        } else {
                            val consumedToken = pendingHostPings.remove(correlationId)
                            check(consumedToken === expectedToken) {
                                "Host PING correlation ownership changed"
                            }
                            Arrays.fill(consumedToken, 0.toByte())
                            encoded = null
                            accepted = true
                        }
                    } finally {
                        outboundApiCallInProgress = false
                    }
                }
            } finally {
                Arrays.fill(tokenCopy, 0.toByte())
                encoded?.let { Arrays.fill(it, 0.toByte()) }
            }
            return accepted
        }

        /**
         * Queue an empty FIN write that closes the local Control-stream direction.
         *
         * <p>FIN shares the bounded send-count ledger, is tracked until its exact successful native
         * completion, and permanently fences later request or response submissions.
         *
         * @return Whether this call uniquely reserved and queued local FIN.
         */
        fun finishControlStream(): Boolean {
            var accepted = false
            synchronized(terminalPublicationLock) {
                if (outboundApiCallInProgress ||
                    !canAcceptOutboundLocked() ||
                    localFinRequested
                ) {
                    return false
                }
                outboundApiCallInProgress = true
                try {
                    val frame = ByteArray(0)
                    if (!reserveOutboundLocked(
                            frame,
                            correlationId = null,
                            expectedResponse = null,
                            fin = true,
                        )
                    ) {
                        return false
                    }
                    localFinRequested = true
                    val tag = requireNotNull(outboundSends.values.lastOrNull()).tag
                    if (!submitActor { submitOutboundOnActor(tag) }) {
                        discardOutboundLocked(tag)
                        localFinRequested = false
                    } else {
                        accepted = true
                    }
                } finally {
                    outboundApiCallInProgress = false
                }
            }
            return accepted
        }

        /**
         * Close the actor and its native transport. This operation is idempotent.
         */
        override fun close() {
            requestClose(NORMAL_CLOSE_CODE)
        }

        /**
         * Fail closed with protocol-v1 RESOURCE_LIMIT.
         *
         * <p>This narrow internal boundary prevents application callers from selecting arbitrary QUIC
         * close codes. It races idempotently with ordinary caller close and every terminal actor path.
         */
        internal fun closeForResourceLimit() {
            requestClose(RESOURCE_LIMIT_CODE)
        }

        /**
         * Linearize one caller-initiated close code and submit serialized cleanup.
         *
         * @param appCode Fixed protocol-v1 application close code.
         */
        private fun requestClose(appCode: Long) {
            val claimed =
                synchronized(terminalPublicationLock) {
                    if (terminalClaim != TerminalClaim.NONE) {
                        false
                    } else {
                        terminalClaim = TerminalClaim.CALLER_CLOSE
                        requestedCloseCode.set(appCode)
                        closeRequested.set(true)
                        outboundApiReady = false
                        true
                    }
                }
            if (!claimed) {
                return
            }
            if (!submitActor { closeOnActor() }) {
                cancelOutsideActor()
            }
        }

        private fun startOnActor() {
            if (state != State.NEW || closeRequested.get()) {
                closeOnActor()
                return
            }
            var burnedTicket: VolatileEarlyAdmissionTicket? = null
            var ticketBytes: ByteArray? = null
            var admissionRequest: ByteArray? = null
            var earlyHello: ByteArray? = null
            var earlyAttempt: QuicEarlyAdmissionAttempt? = null
            try {
                admission = admissionCodec.prepare(capabilityBits, softwareVersion)
                if (closeRequested.get()) {
                    closeOnActor()
                    return
                }
                connectionTimeout =
                    scheduler.schedule(
                        {
                            submitDeadline {
                                if (closeRequested.get()) {
                                    closeOnActor()
                                } else if (state == State.CONNECTING) {
                                    fail(StreamingConnectionFailure.CONNECTION_TIMED_OUT, null)
                                }
                            }
                        },
                        connectionTimeoutMillis,
                        TimeUnit.MILLISECONDS,
                    )
                if (closeRequested.get()) {
                    closeOnActor()
                    return
                }
                val config =
                    QuicTransportConfig(
                        host,
                        port,
                        QuicTransportProfile.STREAMING,
                        binding.hostIdentity,
                    )
                burnedTicket = earlyTicketStore.take(binding)
                val startAccepted =
                    if (burnedTicket == null) {
                        transport.start(config)
                    } else {
                        val ownedTicket = burnedTicket.takeBytes()
                        ticketBytes = ownedTicket
                        val requestBytes = checkNotNull(admission).copyRequestBytes()
                        admissionRequest = requestBytes
                        val encodedEarlyHello = admissionCodec.assembleEarlyHello(requestBytes)
                        earlyHello = encodedEarlyHello
                        val attempt = QuicEarlyAdmissionAttempt(ownedTicket, encodedEarlyHello)
                        earlyAttempt = attempt
                        earlyHelloAttempted = true
                        transport.startWithEarlyAdmission(config, attempt)
                    }
                if (closeRequested.get()) {
                    closeOnActor()
                    return
                }
                if (!startAccepted) {
                    fail(StreamingConnectionFailure.START_FAILED, null)
                    return
                }
                state = State.CONNECTING
            } catch (failure: Throwable) {
                if (closeRequested.get()) {
                    closeOnActor()
                } else {
                    fail(StreamingConnectionFailure.START_FAILED, failure)
                }
            } finally {
                burnedTicket?.close()
                ticketBytes?.let { Arrays.fill(it, 0.toByte()) }
                admissionRequest?.let { Arrays.fill(it, 0.toByte()) }
                earlyHello?.let { Arrays.fill(it, 0.toByte()) }
                earlyAttempt?.close()
            }
        }

        private fun transferTransportEvent(event: QuicTransportEvent) {
            if (event.generation != transport.generation || closeRequested.get()) {
                return
            }
            if (event is QuicTransportEvent.AudioPcmBlock) {
                transferAudioPcmBlock(event)
                return
            }
            val owned =
                when (event) {
                    is QuicTransportEvent.HandshakeComplete -> {
                        OwnedTransportEvent.Handshake(
                            event.copyExporter(),
                            event.copyPeerSpkiSha256(),
                            event.resumed,
                        )
                    }

                    is QuicTransportEvent.ResumptionTicket -> {
                        OwnedTransportEvent.ResumptionTicket(event.takeTicket())
                    }

                    is QuicTransportEvent.CursorRecord -> OwnedTransportEvent.Cursor(event.take())

                    is QuicTransportEvent.Stream0Data -> {
                        OwnedTransportEvent.Data(
                            event.offset,
                            event.copyData(),
                            event.fin,
                            event.earlyData,
                        )
                    }

                    is QuicTransportEvent.Stream0SendComplete -> {
                        OwnedTransportEvent.SendComplete(event.tag, event.status)
                    }

                    is QuicTransportEvent.Closed -> {
                        OwnedTransportEvent.Closed(event.status, event.appCode)
                    }

                    is QuicTransportEvent.VideoRecoveryRequired -> {
                        OwnedTransportEvent.VideoRecoveryRequired(event.sessionWireId)
                    }

                    is QuicTransportEvent.DirectInputSenderReady -> {
                        OwnedTransportEvent.DirectInputSenderReady(event.sessionWireId)
                    }

                    is QuicTransportEvent.VideoAccessUnit -> {
                        val byteCount = event.ownedByteCount
                        if (!tryReserveOwnedVideoBytes(byteCount)) {
                            if (!submitActor {
                                    fail(
                                        StreamingConnectionFailure.MEDIA_PIPELINE_OVERFLOW,
                                        null,
                                    )
                                }
                            ) {
                                cancelOutsideActor()
                            }
                            return
                        }
                        try {
                            OwnedTransportEvent.VideoAccessUnit(
                                event.takeAccessUnit(),
                                event.sessionWireId,
                                event.keyFrame,
                                event.frameId,
                                event.codecConfigurationGeneration,
                            )
                        } catch (failure: Throwable) {
                            releaseOwnedVideoBytes(byteCount)
                            throw failure
                        }
                    }

                    is QuicTransportEvent.AudioPcmBlock -> {
                        return
                    }
                }
            val delivery = Runnable {
                try {
                    if (closeRequested.get()) {
                        closeOnActor()
                    } else {
                        handleTransportEvent(owned)
                    }
                } finally {
                    owned.clear()
                    if (owned is OwnedTransportEvent.VideoAccessUnit) {
                        releaseOwnedVideoBytes(owned.reservedByteCount)
                    } else if (owned is OwnedTransportEvent.AudioPcmBlock) {
                        releaseOwnedAudioBytes(owned.reservedByteCount)
                    }
                }
            }
            val task = if (owned is OwnedTransportEvent.Cursor) CursorEventQueue.delivery(owned.record, delivery) else delivery
            if (!submitActor(task)) {
                owned.clear()
                if (owned is OwnedTransportEvent.VideoAccessUnit) {
                    releaseOwnedVideoBytes(owned.reservedByteCount)
                } else if (owned is OwnedTransportEvent.AudioPcmBlock) {
                    releaseOwnedAudioBytes(owned.reservedByteCount)
                }
                cancelOutsideActor()
            }
        }

        /**
         * Transfer one native PCM callback through a fixed two-slot newest-wins actor handoff.
         *
         * <p>The oldest slot may already be executing and is never retracted. When both slots are
         * occupied, the newest still-queued slot is overwritten and moved to the actor-queue tail. If
         * no queued slot can be replaced, the incoming Audio block is securely discarded; Audio alone
         * never terminates an otherwise healthy stream. Video retains its independent fail-closed byte
         * and queue protection.
         *
         * @param event Native callback-owned fixed-profile PCM block.
         */
        private fun transferAudioPcmBlock(event: QuicTransportEvent.AudioPcmBlock) {
            val byteCount = event.ownedByteCount
            if (byteCount != AUDIO_PCM_BLOCK_BYTES) {
                if (!submitActor {
                        fail(
                            StreamingConnectionFailure.MEDIA_PIPELINE_OVERFLOW,
                            null,
                        )
                    }
                ) {
                    cancelOutsideActor()
                }
                return
            }

            val owned =
                OwnedTransportEvent.AudioPcmBlock(
                    event.takeInterleavedPcm(),
                    event.sessionWireId,
                    event.firstPcmSampleIndex,
                    event.recoveredPacketCount,
                    event.concealedPacketCount,
                )
            val discarded = ArrayList<OwnedTransportEvent.AudioPcmBlock>(2)
            synchronized(audioTransferLock) {
                val generationSlotCount =
                    pendingAudioTransferTasks.count {
                        it.sessionWireId == owned.sessionWireId
                    }
                if (closeRequested.get()) {
                    discarded.add(owned)
                } else if (
                    generationSlotCount < OpusAudioReceiveLimits.MAXIMUM_IN_FLIGHT_BLOCKS &&
                    tryReserveOwnedAudioBytes(byteCount)
                ) {
                    val task = AudioTransferTask(owned)
                    pendingAudioTransferTasks.addLast(task)
                    try {
                        executor.execute(task)
                    } catch (_: RejectedExecutionException) {
                        check(pendingAudioTransferTasks.remove(task))
                        task.retainedEvent = null
                        releaseOwnedAudioBytes(byteCount)
                        discarded.add(owned)
                    }
                } else {
                    val replaceable =
                        pendingAudioTransferTasks.lastOrNull { task ->
                            task.sessionWireId == owned.sessionWireId &&
                                !task.executionStarted &&
                                task.retainedEvent != null
                        }
                    if (replaceable == null || !executor.remove(replaceable)) {
                        discarded.add(owned)
                    } else {
                        val previous = requireNotNull(replaceable.retainedEvent)
                        replaceable.retainedEvent = owned
                        check(pendingAudioTransferTasks.remove(replaceable))
                        pendingAudioTransferTasks.addLast(replaceable)
                        discarded.add(previous)
                        try {
                            executor.execute(replaceable)
                        } catch (_: RejectedExecutionException) {
                            check(pendingAudioTransferTasks.remove(replaceable))
                            replaceable.retainedEvent = null
                            releaseOwnedAudioBytes(byteCount)
                            discarded.add(owned)
                        }
                    }
                }
            }
            discarded.forEach(OwnedTransportEvent.AudioPcmBlock::clearPcm)
        }

        private fun handleTransportEvent(event: OwnedTransportEvent) {
            when (event) {
                is OwnedTransportEvent.Handshake -> {
                    handleHandshake(event)
                }

                is OwnedTransportEvent.ResumptionTicket -> {
                    handleResumptionTicket(event)
                }

                is OwnedTransportEvent.Cursor -> handleCursorRecord(event.record)

                is OwnedTransportEvent.Data -> {
                    handleData(event)
                }

                is OwnedTransportEvent.VideoAccessUnit -> {
                    handleVideoAccessUnit(event)
                }

                is OwnedTransportEvent.AudioPcmBlock -> {
                    handleAudioPcmBlock(event)
                }

                is OwnedTransportEvent.VideoRecoveryRequired -> {
                    handleVideoRecoveryRequired(event)
                }

                is OwnedTransportEvent.DirectInputSenderReady -> {
                    handleDirectInputSenderReady(event)
                }

                is OwnedTransportEvent.SendComplete -> {
                    handleSendComplete(event)
                }

                is OwnedTransportEvent.Closed -> {
                    handleNativeClosed(event)
                }
            }
        }

        /**
         * Expose a successor input sender only after native predecessor-lane retirement completes.
         *
         * @param event Exact successor wire identity emitted by the transport.
         */
        private fun handleDirectInputSenderReady(event: OwnedTransportEvent.DirectInputSenderReady) {
            val readyEvent =
                synchronized(terminalPublicationLock) {
                    val successor = acceptedStartSession
                    check(
                        state == State.READY &&
                            directSessionState == DirectSessionState.STREAMING &&
                            replacementState == ReplacementState.COMMITTED_INPUT_RETIRING &&
                            !directInputSenderReady &&
                            successor?.sessionWireId == event.sessionWireId,
                    ) {
                        "Reliable Input Lane readiness does not match the committed successor"
                    }
                    directInputSenderReady = true
                    replacementState = ReplacementState.IDLE
                    StreamingConnectionEvent.SessionReplacementInputReady(
                        transport.generation,
                        event.sessionWireId,
                    )
                }
            check(publishIfOpen(readyEvent)) {
                "Replacement input readiness lost its open actor"
            }
        }

        /**
         * Start the client microphone stream when both Hello endpoints negotiated it.
         *
         * @param sessionWireId Active Stream Session wire identifier.
         */
        private fun startMicrophoneIfNegotiated(sessionWireId: Long) {
            val negotiated =
                synchronized(terminalPublicationLock) {
                    directSessionState == DirectSessionState.STREAMING &&
                        binding.observedAcl and HostSecurityBinding.ACL_PERMISSION_SEND_INPUT != 0L &&
                        com.limelight.binding.audio.MicrophoneConfig.enabled &&
                        isCapabilityNegotiated(
                            StreamingAdmissionResponse.CAPABILITY_MIC_DATAGRAM,
                        )
                }
            if (!negotiated) {
                return
            }
            stopMicrophone()
            microphoneSessionWireId = sessionWireId
            micSequence.set(FIRST_INPUT_SEQUENCE)
            val stream =
                com.limelight.binding.audio.MicrophoneStream { opus ->
                    val seq = micSequence.getAndIncrement()
                    try {
                        val datagram =
                            ProtocolV1Bridge.encodeDirectMicDatagram(
                                microphoneSessionWireId,
                                seq,
                                opus,
                            )
                        if (microphoneSessionWireId != 0L) {
                            transport.sendDirectMicDatagram(datagram)
                        }
                    } catch (e: IllegalArgumentException) {
                        LimeLog.warning("Microphone stream: datagram encode rejected: ${e.message}")
                    } catch (e: IllegalStateException) {
                        LimeLog.warning("Microphone stream: native encoder unavailable: ${e.message}")
                    }
                }
            if (stream.start()) {
                microphoneStream = stream
                LimeLog.info("Microphone stream active (session $sessionWireId)")
            }
        }

        /**
         * Stop the client microphone stream.
         */
        private fun stopMicrophone() {
            microphoneStream?.stop()
            microphoneStream = null
            microphoneSessionWireId = 0L
        }

        /**
         * Classify one callback identity against active, dormant, and recently retired generations.
         *
         * @param sessionWireId Nonzero callback Stream Session wire identifier.
         * @return Exact actor-owned generation role.
         */
        private fun classifyMediaGenerationLocked(sessionWireId: Long): MediaGenerationRole =
            when {
                acceptedStartSession?.sessionWireId == sessionWireId -> {
                    MediaGenerationRole.ACTIVE
                }

                preparedMediaReceiveGenerationInstalled &&
                    preparedReplacement?.response?.successor?.sessionWireId == sessionWireId -> {
                    MediaGenerationRole.PREPARED
                }

                retiredSessionWireIds.contains(sessionWireId) -> {
                    MediaGenerationRole.RETIRED
                }

                else -> {
                    MediaGenerationRole.UNKNOWN
                }
            }

        private fun handleCursorRecord(record: SequencedCursorUpdate) {
            val wire = record.update.wireId
            if (state != State.READY ||
                negotiatedDisplayExtensions and DisplayCatalogSnapshot.EXT_CURSOR_CHANNELS == 0L
            ) {
                fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
                return
            }
            val cursor = synchronized(terminalPublicationLock) {
                val publish = when (classifyMediaGenerationLocked(wire)) {
                    MediaGenerationRole.ACTIVE -> when (directSessionState) {
                        DirectSessionState.STREAMING -> true
                        DirectSessionState.READY_PENDING -> false
                        else -> return
                    }
                    MediaGenerationRole.PREPARED -> {
                        if (replacementState != ReplacementState.COMMIT_PENDING) return
                        false
                    }
                    MediaGenerationRole.RETIRED, MediaGenerationRole.UNKNOWN -> return
                }
                val cursorState = cursorStates.getOrPut(wire) { CursorChannelState() }
                cursorState.accept(record)
                if (publish) cursorState.take() else null
            }
            if (cursor != null) publishIfOpen(StreamingConnectionEvent.CursorUpdated(transport.generation, cursor))
        }

        private fun publishDeferredCursor(wire: Long) {
            val cursor = synchronized(terminalPublicationLock) { cursorStates[wire]?.take() } ?: return
            publishIfOpen(StreamingConnectionEvent.CursorUpdated(transport.generation, cursor))
        }

        /**
         * Retain a bounded identity tombstone for callbacks already queued at native retirement.
         *
         * @param sessionWireId Exact retired or cancelled generation wire identifier.
         */
        private fun rememberRetiredSessionWireIdLocked(sessionWireId: Long) {
            cursorStates.remove(sessionWireId)
            retiredSessionWireIds.remove(sessionWireId)
            retiredSessionWireIds.addLast(sessionWireId)
            while (retiredSessionWireIds.size > MAXIMUM_RETIRED_SESSION_WIRE_IDS) {
                retiredSessionWireIds.removeFirst()
            }
        }

        /**
         * Handle one native bounded-reassembly recovery notification on the actor thread.
         *
         * <p>Native notifications and application pipeline recovery share the same coalescing state.
         * A local bounded-send rejection cannot be recovered by another native notification, so it
         * fails closed.
         */
        private fun handleVideoRecoveryRequired(event: OwnedTransportEvent.VideoRecoveryRequired) {
            val role =
                synchronized(terminalPublicationLock) {
                    classifyMediaGenerationLocked(event.sessionWireId)
                }
            when (role) {
                MediaGenerationRole.ACTIVE -> {
                    val repair = synchronized(terminalPublicationLock) {
                        // A predecessor cannot receive new control requests across the commit.
                        if (replacementState == ReplacementState.COMMIT_PENDING) return
                        requestFreshIdr()
                    }
                    if (repair == null) {
                        fail(StreamingConnectionFailure.MEDIA_PIPELINE_OVERFLOW, null)
                    }
                }

                MediaGenerationRole.PREPARED -> {
                    synchronized(terminalPublicationLock) {
                        check(
                            replacementState == ReplacementState.COMMIT_PENDING &&
                                preparedMediaReceiveGenerationInstalled,
                        ) {
                            "Dormant Video recovery arrived outside replacement commit"
                        }
                        preparedVideoRecoveryRequired = true
                    }
                }

                MediaGenerationRole.RETIRED -> {
                    Unit
                }

                MediaGenerationRole.UNKNOWN -> {
                    fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
                }
            }
        }

        /**
         * Retain one complete Video event until the actor task releases its owned copy.
         *
         * @param byteCount Positive complete access-unit size.
         * @return Whether the per-connection actor transfer budget accepted the bytes.
         */
        private fun tryReserveOwnedVideoBytes(byteCount: Int): Boolean {
            val maximumAccessUnitBytes =
                maximumAcceptedVideoAccessUnitBytes.get()
            val maximumPipelineBytes =
                maximumPendingOwnedVideoBytes.get()
            if (
                byteCount <= 0 ||
                byteCount.toLong() > maximumAccessUnitBytes ||
                byteCount.toLong() > maximumPipelineBytes
            ) {
                return false
            }
            while (true) {
                val current = pendingOwnedVideoBytes.get()
                if (byteCount.toLong() > maximumPipelineBytes - current) {
                    return false
                }
                if (pendingOwnedVideoBytes.compareAndSet(current, current + byteCount)) {
                    return true
                }
            }
        }

        /**
         * Release one actor-transfer Video reservation.
         *
         * @param byteCount Exact previously reserved byte count.
         */
        private fun releaseOwnedVideoBytes(byteCount: Int) {
            val remaining = pendingOwnedVideoBytes.addAndGet(-byteCount.toLong())
            check(remaining >= 0) {
                "Streaming actor Video byte budget underflow"
            }
        }

        /**
         * Retain one fixed PCM block until the actor task releases its owned copy.
         *
         * @param byteCount Exact interleaved PCM byte count.
         * @return Whether the fixed two-block transfer budget accepted the block.
         */
        private fun tryReserveOwnedAudioBytes(byteCount: Int): Boolean {
            val maximumBytes = maximumPendingOwnedAudioBytes.get()
            if (byteCount != AUDIO_PCM_BLOCK_BYTES) {
                return false
            }
            while (true) {
                val current = pendingOwnedAudioBytes.get()
                if (byteCount.toLong() > maximumBytes - current) {
                    return false
                }
                if (pendingOwnedAudioBytes.compareAndSet(current, current + byteCount)) {
                    return true
                }
            }
        }

        /**
         * Release one actor-transfer Audio reservation.
         *
         * @param byteCount Exact previously reserved byte count.
         */
        private fun releaseOwnedAudioBytes(byteCount: Int) {
            val remaining = pendingOwnedAudioBytes.addAndGet(-byteCount.toLong())
            check(remaining >= 0) {
                "Streaming actor Audio byte budget underflow"
            }
        }

        /**
         * Remove, release, and overwrite every Audio transfer that has not begun actor execution.
         *
         * <p>An executing slot remains owned by its task and clears itself in `finally`. This method is
         * safe from either the actor terminal path or the external cancellation fallback.
         */
        private fun clearPendingAudioTransfers() {
            val discarded = ArrayList<OwnedTransportEvent.AudioPcmBlock>()
            synchronized(audioTransferLock) {
                val iterator = pendingAudioTransferTasks.iterator()
                while (iterator.hasNext()) {
                    val task = iterator.next()
                    if (!task.executionStarted && executor.remove(task)) {
                        task.retainedEvent?.let(discarded::add)
                        task.retainedEvent = null
                        iterator.remove()
                        releaseOwnedAudioBytes(AUDIO_PCM_BLOCK_BYTES)
                    }
                }
            }
            discarded.forEach(OwnedTransportEvent.AudioPcmBlock::clearPcm)
        }

        /**
         * Validate and publish or briefly defer one complete H.264 access unit.
         *
         * <p>Network ordering may deliver DATAGRAMs after the Host has accepted SESSION_READY but
         * before its reliable success response reaches this actor. A bounded pre-success queue
         * preserves that first IDR and is released only after the correlated success is published.
         *
         * @param event Actor-owned complete access unit.
         */
        private fun handleVideoAccessUnit(event: OwnedTransportEvent.VideoAccessUnit) {
            var deferUntilSuccess = false
            val generationAccepted =
                synchronized(terminalPublicationLock) {
                    if (state != State.READY) {
                        return@synchronized false
                    }
                    when (classifyMediaGenerationLocked(event.sessionWireId)) {
                        MediaGenerationRole.ACTIVE -> {
                            val active = acceptedStartSession ?: return@synchronized false
                            deferUntilSuccess =
                                directSessionState == DirectSessionState.READY_PENDING
                            (
                                directSessionState == DirectSessionState.READY_PENDING ||
                                    directSessionState == DirectSessionState.STREAMING
                            ) &&
                                event.codecConfigurationGeneration ==
                                active.video.codecConfigurationGeneration
                        }

                        MediaGenerationRole.PREPARED -> {
                            val successor =
                                preparedReplacement?.response?.successor
                                    ?: return@synchronized false
                            deferUntilSuccess = true
                            directSessionState == DirectSessionState.STREAMING &&
                                replacementState == ReplacementState.COMMIT_PENDING &&
                                event.codecConfigurationGeneration ==
                                successor.video.codecConfigurationGeneration
                        }

                        MediaGenerationRole.RETIRED -> {
                            return
                        }

                        MediaGenerationRole.UNKNOWN -> {
                            false
                        }
                    }
                }
            if (!generationAccepted) {
                fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
                return
            }
            val published =
                StreamingConnectionEvent.VideoAccessUnit(
                    transport.generation,
                    event.takeBytes(),
                    event.keyFrame,
                    event.frameId,
                    event.codecConfigurationGeneration,
                )
            if (deferUntilSuccess) {
                val publishedBytes = published.size
                if (
                    maximumDeferredVideoBytes <= 0 ||
                    publishedBytes > maximumDeferredVideoBytes
                ) {
                    published.clearForDiscard()
                    fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
                    return
                }
                if (published.keyFrame) {
                    clearDeferredVideoLocked()
                    deferredVideoAccessUnits.addLast(published)
                    deferredVideoBytes = publishedBytes
                    return
                }
                if (
                    deferredVideoAccessUnits.firstOrNull()?.keyFrame != true ||
                    deferredVideoAccessUnits.size >= MAXIMUM_DEFERRED_VIDEO_EVENTS ||
                    publishedBytes > maximumDeferredVideoBytes - deferredVideoBytes
                ) {
                    published.clearForDiscard()
                    return
                }
                deferredVideoAccessUnits.addLast(published)
                deferredVideoBytes += publishedBytes
                return
            }

            val accepted = publishIfOpen(published)
            published.clearForDiscard()
            if (!accepted) {
                fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
            }
        }

        /**
         * Publish every pre-success access unit after SESSION_READY success.
         *
         * @return Whether every deferred event reached the still-open listener.
         */
        private fun publishDeferredVideoAccessUnits(): Boolean {
            while (deferredVideoAccessUnits.isNotEmpty()) {
                val event = deferredVideoAccessUnits.removeFirst()
                deferredVideoBytes -= event.size
                val accepted = publishIfOpen(event)
                event.clearForDiscard()
                if (!accepted) {
                    clearDeferredVideoLocked()
                    return false
                }
            }
            check(deferredVideoBytes == 0) {
                "Deferred Video byte accounting did not drain to zero"
            }
            return true
        }

        /**
         * Overwrite and discard every pre-success Video event.
         */
        private fun clearDeferredVideoLocked() {
            while (deferredVideoAccessUnits.isNotEmpty()) {
                val event = deferredVideoAccessUnits.removeFirst()
                deferredVideoBytes -= event.size
                event.clearForDiscard()
            }
            check(deferredVideoBytes == 0) {
                "Deferred Video byte budget underflow"
            }
        }

        /**
         * Validate and publish or briefly defer one complete fixed-profile PCM block.
         *
         * <p>At most two pre-success blocks are retained. A newer block replaces the oldest one so a
         * reliable SESSION_READY response delay cannot become persistent playback latency.
         *
         * @param event Actor-owned complete PCM block.
         */
        private fun handleAudioPcmBlock(event: OwnedTransportEvent.AudioPcmBlock) {
            val audioNegotiated =
                isCapabilityNegotiated(StreamingAdmissionResponse.CAPABILITY_AUDIO_DATAGRAM)
            var deferUntilSuccess = false
            val generationAccepted =
                synchronized(terminalPublicationLock) {
                    if (state != State.READY ||
                        !audioNegotiated ||
                        event.firstPcmSampleIndex %
                        OpusAudioReceiveLimits.BLOCK_SAMPLES_PER_CHANNEL != 0L
                    ) {
                        return@synchronized false
                    }
                    when (classifyMediaGenerationLocked(event.sessionWireId)) {
                        MediaGenerationRole.ACTIVE -> {
                            deferUntilSuccess =
                                directSessionState == DirectSessionState.READY_PENDING
                            configuredSessionReadyRequest != null &&
                                (
                                    directSessionState == DirectSessionState.READY_PENDING ||
                                        directSessionState == DirectSessionState.STREAMING
                                )
                        }

                        MediaGenerationRole.PREPARED -> {
                            deferUntilSuccess = true
                            preparedSessionReadyRequest != null &&
                                directSessionState == DirectSessionState.STREAMING &&
                                replacementState == ReplacementState.COMMIT_PENDING
                        }

                        MediaGenerationRole.RETIRED -> {
                            return
                        }

                        MediaGenerationRole.UNKNOWN -> {
                            false
                        }
                    }
                }
            if (!generationAccepted) {
                fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
                return
            }
            val published =
                StreamingConnectionEvent.AudioPcmBlock(
                    transport.generation,
                    event.takeInterleavedPcm(),
                    event.firstPcmSampleIndex,
                    event.recoveredPacketCount,
                    event.concealedPacketCount,
                )
            if (deferUntilSuccess) {
                if (
                    deferredAudioPcmBlocks.size >=
                    OpusAudioReceiveLimits.MAXIMUM_IN_FLIGHT_BLOCKS
                ) {
                    deferredAudioPcmBlocks.removeFirst().clearForDiscard()
                }
                deferredAudioPcmBlocks.addLast(published)
                return
            }
            val accepted = publishIfOpen(published)
            published.clearForDiscard()
            if (!accepted) {
                fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
            }
        }

        /**
         * Publish every pre-success PCM block after SESSION_READY success.
         *
         * @return Whether every deferred event reached the still-open listener.
         */
        private fun publishDeferredAudioPcmBlocks(): Boolean {
            while (deferredAudioPcmBlocks.isNotEmpty()) {
                val event = deferredAudioPcmBlocks.removeFirst()
                val accepted = publishIfOpen(event)
                event.clearForDiscard()
                if (!accepted) {
                    clearDeferredAudioLocked()
                    return false
                }
            }
            return true
        }

        /** Overwrite and discard every pre-success PCM block. */
        private fun clearDeferredAudioLocked() {
            while (deferredAudioPcmBlocks.isNotEmpty()) {
                deferredAudioPcmBlocks.removeFirst().clearForDiscard()
            }
        }

        /**
         * Require fresh successor and replacement identifiers for one Host preparation.
         *
         * @param predecessor Exact active session proposal.
         * @param preparation Candidate dormant successor transaction.
         * @return Whether wire and UUID identities are pairwise distinct.
         */
        private fun hasFreshReplacementIdentities(
            predecessor: StartSessionResponse,
            preparation: PrepareSessionReplacementResponse,
        ): Boolean {
            if (predecessor.sessionWireId == preparation.successor.sessionWireId) {
                return false
            }
            val predecessorId = predecessor.copySessionId()
            val successorId = preparation.successor.copySessionId()
            val replacementId = preparation.copyReplacementId()
            return try {
                !MessageDigest.isEqual(predecessorId, successorId) &&
                    !MessageDigest.isEqual(predecessorId, replacementId) &&
                    !MessageDigest.isEqual(successorId, replacementId)
            } finally {
                Arrays.fill(predecessorId, 0.toByte())
                Arrays.fill(successorId, 0.toByte())
                Arrays.fill(replacementId, 0.toByte())
            }
        }

        /**
         * Compute the remaining Client commit-submission lifetime from a monotonic clock.
         *
         * @param prepared Exact transaction whose lifetime is measured.
         * @return Positive remaining nanoseconds, zero at the boundary, or a negative elapsed
         * overrun.
         */
        private fun replacementRemainingNanosLocked(prepared: PreparedReplacement): Long =
            prepared.commitLifetimeNanos -
                (monotonicNanos() - prepared.preparedAtNanos)

        /** Cancel and release the sole scheduled replacement deadline. */
        private fun cancelReplacementDeadlineLocked() {
            replacementDeadline?.cancel(false)
            replacementDeadline = null
        }

        /**
         * Arm the exact remaining lifetime for one still-prepared Host transaction.
         *
         * @param prepared Exact transaction retained by [preparedReplacement].
         */
        private fun rearmReplacementDeadlineLocked(prepared: PreparedReplacement) {
            check(
                replacementState == ReplacementState.PREPARED &&
                    preparedReplacement === prepared,
            ) {
                "Only the retained prepared replacement may own a deadline"
            }
            cancelReplacementDeadlineLocked()
            val delayNanos = replacementRemainingNanosLocked(prepared).coerceAtLeast(0L)
            replacementDeadline =
                scheduler.schedule(
                    {
                        submitDeadline {
                            expirePreparedReplacementOnActor(prepared)
                        }
                    },
                    delayNanos,
                    TimeUnit.NANOSECONDS,
                )
        }

        /**
         * Expire one still-current dormant successor without changing its predecessor.
         *
         * <p>A scheduler may wake slightly early. In that case the actor rearms only the exact
         * remaining monotonic interval instead of shortening the Host-provided lifetime.
         *
         * @param expected Identity of the transaction captured by the scheduled task.
         */
        private fun expirePreparedReplacementOnActor(expected: PreparedReplacement) {
            var expired: StreamingConnectionEvent.SessionReplacementExpired? = null
            synchronized(terminalPublicationLock) {
                if (replacementState != ReplacementState.PREPARED ||
                    preparedReplacement !== expected
                ) {
                    return
                }
                if (replacementRemainingNanosLocked(expected) > 0L) {
                    rearmReplacementDeadlineLocked(expected)
                    return
                }
                check(!preparedMediaReceiveGenerationInstalled) {
                    "A prepared replacement deadline retained a native media generation"
                }
                clearDeferredAudioLocked()
                clearDeferredVideoLocked()
                clearPreparedReplacementLocked()
                expired =
                    StreamingConnectionEvent.SessionReplacementExpired(
                        transport.generation,
                        expected.request,
                        expected.response,
                    )
            }
            check(publishIfOpen(requireNotNull(expired))) {
                "Replacement expiry lost its open actor"
            }
        }

        /**
         * Release all dormant-successor ownership while retaining the active predecessor.
         */
        private fun clearPreparedReplacementLocked() {
            check(!preparedMediaReceiveGenerationInstalled) {
                "Prepared native media generation must be cancelled before ownership is cleared"
            }
            cancelReplacementDeadlineLocked()
            preparedReplacement = null
            preparedSessionReadyRequest = null
            preparedMediaReceiveGenerationInstalled = false
            preparedVideoRecoveryRequired = false
            preparedVideoPipelineBytes = 0
            replacementState = ReplacementState.IDLE
            restoreActiveMediaBudgetsLocked()
        }

        /**
         * Cancel an installed dormant media generation and tolerate callbacks already queued for it.
         *
         * @return Whether no generation was installed or native cancelled the exact successor.
         */
        private fun cancelPreparedMediaReceiveGenerationLocked(): Boolean {
            if (!preparedMediaReceiveGenerationInstalled) {
                return true
            }
            val successorWireId =
                preparedReplacement?.response?.successor?.sessionWireId ?: return false
            if (!transport.cancelPreparedMediaReceiveGeneration(successorWireId)) {
                return false
            }
            rememberRetiredSessionWireIdLocked(successorWireId)
            preparedMediaReceiveGenerationInstalled = false
            preparedVideoPipelineBytes = 0
            clearDeferredAudioLocked()
            clearDeferredVideoLocked()
            restoreActiveMediaBudgetsLocked()
            return true
        }

        /** Restore transfer admission to the sole active receive generation. */
        private fun restoreActiveMediaBudgetsLocked() {
            maximumAcceptedVideoAccessUnitBytes.set(
                activeMaximumVideoAccessUnitBytes.toLong(),
            )
            maximumPendingOwnedVideoBytes.set(activeVideoPipelineBytes.toLong())
            maximumPendingOwnedAudioBytes.set(
                if (configuredSessionReadyRequest != null &&
                    isCapabilityNegotiated(
                        StreamingAdmissionResponse.CAPABILITY_AUDIO_DATAGRAM,
                    )
                ) {
                    OpusAudioReceiveLimits.PIPELINE_BYTES.toLong()
                } else {
                    0L
                },
            )
            maximumDeferredVideoBytes = activeVideoPipelineBytes
        }

        /**
         * Test one exact capability against the frozen Client/Host intersection.
         *
         * @param capability One defined capability bit.
         * @return Whether both peers advertised the capability.
         */
        private fun isCapabilityNegotiated(capability: Long): Boolean {
            val hostCapabilities = admittedHostCapabilities ?: return false
            return capabilityBits and hostCapabilities and capability != 0L
        }

        private fun handleHandshake(event: OwnedTransportEvent.Handshake) {
            if (state != State.CONNECTING ||
                !MessageDigest.isEqual(binding.hostIdentity, event.peerSpki) ||
                (event.resumed && !earlyHelloAttempted)
            ) {
                fail(StreamingConnectionFailure.HANDSHAKE_FAILED, null)
                return
            }
            transportResumed = event.resumed
            LimeLog.info(
                "Streaming QUIC handshake completed: resumed=${event.resumed}, " +
                    "early Hello attempted=$earlyHelloAttempted",
            )
            val request =
                admission ?: run {
                    fail(StreamingConnectionFailure.HANDSHAKE_FAILED, null)
                    return
                }
            connectionTimeout?.cancel(false)
            connectionTimeout = null
            val admissionHash = request.copyAdmissionHash()
            val exporter = event.exporter.clone()
            try {
                if (closeRequested.get()) {
                    closeOnActor()
                    return
                }
                admissionTimeout =
                    scheduler.schedule(
                        {
                            submitDeadline {
                                if (closeRequested.get()) {
                                    closeOnActor()
                                } else if (state != State.READY &&
                                    state != State.FAILED &&
                                    state != State.CLOSED
                                ) {
                                    fail(StreamingConnectionFailure.ADMISSION_TIMED_OUT, null)
                                }
                            }
                        },
                        admissionTimeoutMillis,
                        TimeUnit.MILLISECONDS,
                    )
                if (closeRequested.get()) {
                    closeOnActor()
                    return
                }
                state = State.SIGNING
                val cancellation =
                    proofScheduler.submit(
                        transport.generation,
                        binding,
                        exporter,
                        admissionHash,
                        executor,
                        ClientProofCallback { completion ->
                            handleProofCompletion(completion)
                        },
                    )
                proofCancellation = cancellation
                if (closeRequested.get()) {
                    closeOnActor()
                }
            } catch (failure: Throwable) {
                if (closeRequested.get()) {
                    closeOnActor()
                } else {
                    fail(StreamingConnectionFailure.CLIENT_PROOF_FAILED, failure)
                }
            } finally {
                Arrays.fill(exporter, 0.toByte())
                Arrays.fill(admissionHash, 0.toByte())
            }
        }

        /**
         * Retain or commit one replacement TLS ticket without granting it application authority.
         *
         * <p>Tickets that race ahead of the complete admission response remain actor-owned only.
         * Reaching READY moves the newest ticket into the process store; terminal paths overwrite any
         * still-pending ticket.
         *
         * @param event Actor-owned opaque ticket event.
         */
        private fun handleResumptionTicket(event: OwnedTransportEvent.ResumptionTicket) {
            if (state == State.NEW || state == State.CONNECTING ||
                state == State.FAILED || state == State.CLOSED
            ) {
                fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
                return
            }
            LimeLog.info("Streaming QUIC received a volatile one-use resumption ticket")
            val ticket = event.takeTicket()
            if (state == State.READY) {
                earlyTicketStore.replace(binding, ticket)
                return
            }
            pendingResumptionTicket?.let { Arrays.fill(it, 0.toByte()) }
            pendingResumptionTicket = ticket
        }

        private fun handleProofCompletion(completion: ClientProofCompletion) {
            if (closeRequested.get()) {
                if (completion is ClientProofCompletion.Success) {
                    completion.close()
                }
                closeOnActor()
                return
            }
            if (completion.generation != transport.generation || state != State.SIGNING) {
                if (completion is ClientProofCompletion.Success) {
                    completion.close()
                }
                return
            }
            proofCancellation = null
            if (completion !is ClientProofCompletion.Success) {
                fail(StreamingConnectionFailure.CLIENT_PROOF_FAILED, completionFailure(completion))
                return
            }

            var proofPayload: ByteArray? = null
            var admissionRequest: ByteArray? = null
            try {
                val payload = completion.getPayload()
                proofPayload = payload
                val requestBytes = admission?.copyRequestBytes()
                if (requestBytes == null) {
                    fail(StreamingConnectionFailure.CLIENT_PROOF_FAILED, null)
                    return
                }
                admissionRequest = requestBytes
                val batch =
                    if (earlyHelloAttempted) {
                        admissionCodec.assembleProofAfterEarlyHello(
                            binding.credentialScheme,
                            payload,
                            requestBytes,
                        )
                    } else {
                        admissionCodec.assembleProofFirst(
                            binding.credentialScheme,
                            payload,
                            requestBytes,
                        )
                    }
                try {
                    if (closeRequested.get()) {
                        closeOnActor()
                        return
                    }
                    if (!transport.sendStream0(batch, false, PROOF_SEND_TAG)) {
                        fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
                        return
                    }
                    if (closeRequested.get()) {
                        closeOnActor()
                        return
                    }
                    state = State.AWAITING_RESPONSE
                } finally {
                    Arrays.fill(batch, 0.toByte())
                }
            } catch (failure: Throwable) {
                if (closeRequested.get()) {
                    closeOnActor()
                } else {
                    fail(StreamingConnectionFailure.CLIENT_PROOF_FAILED, failure)
                }
            } finally {
                proofPayload?.let { Arrays.fill(it, 0.toByte()) }
                admissionRequest?.let { Arrays.fill(it, 0.toByte()) }
                completion.close()
            }
        }

        private fun handleData(event: OwnedTransportEvent.Data) {
            if (event.early || event.offset < 0) {
                fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
                return
            }

            if (earlyHelloAttempted &&
                (state == State.SIGNING || state == State.AWAITING_RESPONSE)
            ) {
                handleEarlyAttemptAdmissionData(event)
                return
            }

            when (state) {
                State.AWAITING_RESPONSE -> handleAdmissionData(event)
                State.READY -> publishControlData(event.offset, event.bytes, 0, event.fin)
                else -> fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
            }
        }

        /**
         * Classify the first complete response envelope for one Early Hello attempt.
         *
         * <p>TLS resumption does not prove that the server accepted Early Data. A proof-first prefix
         * means quiche delivered the Early Hello under 1-RTT protection. A Hello-first prefix is
         * accepted only for a resumed transport and represents actual server consumption of the
         * Early Hello. The actor never retransmits CLIENT_HELLO itself.
         *
         * @param event Contiguous non-early reverse-stream bytes.
         */
        private fun handleEarlyAttemptAdmissionData(event: OwnedTransportEvent.Data) {
            when (admissionResponseOrder) {
                StreamingAdmissionResponseOrder.PROOF_FIRST -> {
                    handleAdmissionData(event)
                    return
                }

                StreamingAdmissionResponseOrder.HELLO_FIRST -> {
                    handleHelloFirstAdmissionData(event)
                    return
                }

                null -> {
                    Unit
                }
            }

            if (event.offset != responseSize.toLong()) {
                fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
                return
            }
            val prefixByteCount =
                minOf(
                    event.bytes.size,
                    RESPONSE_ENVELOPE_BYTES - responseSize,
                )
            if (responseSize == 0 && prefixByteCount != 0) {
                firstResponseEnvelopeStartedWhileSigning = state == State.SIGNING
            }
            System.arraycopy(event.bytes, 0, responseBytes, responseSize, prefixByteCount)
            responseSize += prefixByteCount
            if (responseSize != RESPONSE_ENVELOPE_BYTES) {
                if (event.fin) {
                    fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
                }
                return
            }

            val prefix = responseBytes.copyOfRange(0, RESPONSE_ENVELOPE_BYTES)
            val order =
                try {
                    admissionCodec.classifyResponseFirstEnvelope(prefix)
                } catch (failure: Throwable) {
                    fail(StreamingConnectionFailure.PROTOCOL_FAILED, failure)
                    return
                } finally {
                    Arrays.fill(prefix, 0.toByte())
                }
            admissionResponseOrder = order
            LimeLog.info("Streaming QUIC admission response order: $order")
            when (order) {
                StreamingAdmissionResponseOrder.PROOF_FIRST -> {
                    if (state != State.AWAITING_RESPONSE ||
                        firstResponseEnvelopeStartedWhileSigning
                    ) {
                        fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
                        return
                    }
                    handleAdmissionData(event, prefixByteCount)
                }

                StreamingAdmissionResponseOrder.HELLO_FIRST -> {
                    if (!transportResumed) {
                        fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
                        return
                    }
                    System.arraycopy(
                        responseBytes,
                        0,
                        earlyHelloResponseBytes,
                        0,
                        RESPONSE_ENVELOPE_BYTES,
                    )
                    Arrays.fill(
                        responseBytes,
                        0,
                        RESPONSE_ENVELOPE_BYTES,
                        0.toByte(),
                    )
                    responseSize = 0
                    earlyHelloResponseSize = RESPONSE_ENVELOPE_BYTES
                    handleHelloFirstAdmissionData(event, prefixByteCount)
                }
            }
        }

        /**
         * Normalize provisional Hello-first response bytes into proof-first decoder order.
         *
         * <p>An accepted resumed transport can receive the fixed 98-byte CLIENT_HELLO response while
         * Client Proof is still being signed. The later 24-byte proof response follows it on the wire.
         * This method retains those physical ranges independently, then constructs the canonical
         * proof-response plus Hello-response buffer consumed by the existing shared decoder. No byte
         * after the provisional response is accepted before the Proof write is queued.
         *
         * @param event Contiguous non-early reverse-stream bytes.
         * @param startIndex First callback byte not consumed by response-order classification.
         */
        private fun handleHelloFirstAdmissionData(
            event: OwnedTransportEvent.Data,
            startIndex: Int = 0,
        ) {
            val expectedOffset = earlyHelloResponseSize.toLong() + responseSize.toLong()
            if (event.offset + startIndex != expectedOffset) {
                fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
                return
            }
            var cursor = startIndex
            if (earlyHelloResponseSize < earlyHelloResponseBytes.size) {
                val count =
                    minOf(
                        event.bytes.size - cursor,
                        earlyHelloResponseBytes.size - earlyHelloResponseSize,
                    )
                System.arraycopy(
                    event.bytes,
                    cursor,
                    earlyHelloResponseBytes,
                    earlyHelloResponseSize,
                    count,
                )
                earlyHelloResponseSize += count
                cursor += count
            }
            if (cursor < event.bytes.size && state != State.AWAITING_RESPONSE) {
                fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
                return
            }
            if (cursor < event.bytes.size) {
                val remainingProofBytes = CLIENT_PROOF_RESPONSE_BYTES - responseSize
                val count = minOf(event.bytes.size - cursor, remainingProofBytes)
                System.arraycopy(event.bytes, cursor, responseBytes, responseSize, count)
                responseSize += count
                cursor += count
            }
            val admissionComplete =
                earlyHelloResponseSize == earlyHelloResponseBytes.size &&
                    responseSize == CLIENT_PROOF_RESPONSE_BYTES
            if (event.fin && !admissionComplete) {
                fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
                return
            }
            if (!admissionComplete) {
                return
            }

            System.arraycopy(
                earlyHelloResponseBytes,
                0,
                responseBytes,
                CLIENT_PROOF_RESPONSE_BYTES,
                earlyHelloResponseBytes.size,
            )
            responseSize = responseBytes.size
            if (!completeAdmission()) {
                return
            }
            if (cursor < event.bytes.size || event.fin) {
                publishControlData(
                    event.offset + cursor,
                    event.bytes,
                    cursor,
                    event.fin,
                )
            }
        }

        /**
         * Consume only the remaining admission prefix and hand any same-callback suffix to READY.
         *
         * @param event Contiguous non-early stream-zero data at the exact expected response offset.
         */
        private fun handleAdmissionData(event: OwnedTransportEvent.Data) {
            handleAdmissionData(event, 0)
        }

        /**
         * Consume proof-first admission bytes beginning at one callback-local index.
         *
         * @param event Contiguous non-early reverse-stream bytes.
         * @param startIndex First callback byte not consumed by response-order classification.
         */
        private fun handleAdmissionData(
            event: OwnedTransportEvent.Data,
            startIndex: Int,
        ) {
            if (event.offset + startIndex != responseSize.toLong()) {
                fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
                return
            }
            val responseRemaining = responseBytes.size - responseSize
            val responseByteCount =
                minOf(event.bytes.size - startIndex, responseRemaining)
            if (event.fin && responseByteCount < responseRemaining) {
                fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
                return
            }
            System.arraycopy(
                event.bytes,
                startIndex,
                responseBytes,
                responseSize,
                responseByteCount,
            )
            responseSize += responseByteCount
            if (responseSize != responseBytes.size) {
                return
            }
            if (!completeAdmission()) {
                return
            }

            val suffixIndex = startIndex + responseByteCount
            val suffixOffset = event.offset + suffixIndex
            val hasSuffix = suffixIndex != event.bytes.size
            if (hasSuffix || event.fin) {
                publishControlData(
                    suffixOffset,
                    event.bytes,
                    suffixIndex,
                    event.fin,
                )
            }
        }

        /**
         * Decode, promote, and publish READY after the exact admission response is complete.
         *
         * @return Whether the actor remains open and ready for normal control-stream delivery.
         */
        private fun completeAdmission(): Boolean {
            try {
                val encodedResponse = responseBytes.clone()
                val response =
                    try {
                        admissionCodec.decodeResponse(encodedResponse)
                    } finally {
                        Arrays.fill(encodedResponse, 0.toByte())
                    }
                if (closeRequested.get()) {
                    closeOnActor()
                    return false
                }
                if (!MessageDigest.isEqual(binding.hostId, response.hostId) ||
                    !transport.promote()
                ) {
                    fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
                    return false
                }
                if (closeRequested.get()) {
                    closeOnActor()
                    return false
                }
                admittedHostCapabilities = response.capabilityBits
                state = State.READY
                val ticket = pendingResumptionTicket
                pendingResumptionTicket = null
                if (ticket != null) {
                    earlyTicketStore.replace(binding, ticket)
                }
                admissionTimeout?.cancel(false)
                admissionTimeout = null
                admission?.close()
                admission = null
                if (closeRequested.get()) {
                    closeOnActor()
                    return false
                }
                if (!publishIfOpen(
                        StreamingConnectionEvent.Ready(
                            transport.generation,
                            response,
                            capabilityBits and response.capabilityBits,
                            StreamingRouteCoordinates(host, port),
                        ),
                    )
                ) {
                    closeOnActor()
                    return false
                }
                if (closeRequested.get()) {
                    closeOnActor()
                    return false
                }
                return state == State.READY
            } catch (failure: Throwable) {
                if (closeRequested.get()) {
                    closeOnActor()
                } else {
                    fail(StreamingConnectionFailure.PROTOCOL_FAILED, failure)
                }
            } finally {
                Arrays.fill(responseBytes, 0.toByte())
                Arrays.fill(earlyHelloResponseBytes, 0.toByte())
            }
            return false
        }

        /**
         * Validate and publish one contiguous piece of the promoted control-stream receive side.
         *
         * @param offset Absolute stream-zero offset of [bytes].
         * @param bytes Actor-owned callback bytes.
         * @param startIndex First application byte within [bytes].
         * @param fin Whether the peer closed its sending side after this callback.
         */
        private fun publishControlData(
            offset: Long,
            bytes: ByteArray,
            startIndex: Int,
            fin: Boolean,
        ) {
            if (state != State.READY ||
                controlFinReceived ||
                startIndex !in 0..bytes.size ||
                offset != nextControlOffset
            ) {
                fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
                return
            }
            val dataSize = bytes.size - startIndex
            if (nextControlOffset > Long.MAX_VALUE - dataSize) {
                fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
                return
            }
            if (dataSize == 0 && !fin) {
                return
            }

            val promotedData =
                if (startIndex == 0) {
                    bytes
                } else {
                    bytes.copyOfRange(startIndex, bytes.size)
                }
            try {
                val assembler =
                    checkNotNull(controlAssembler) {
                        "Control assembler is unavailable after READY"
                    }
                assembler.accept(offset, promotedData, fin) {
                    _,
                    envelope,
                    frame,
                    ->
                    handleControlFrame(envelope, frame)
                }
                nextControlOffset += dataSize
                controlFinReceived = fin
                if (fin) {
                    val unanswered =
                        synchronized(terminalPublicationLock) {
                            pendingResponses.isNotEmpty()
                        }
                    check(!unanswered) {
                        "Host closed Control with unanswered Client requests"
                    }
                }
                if (!publishIfOpen(
                        StreamingConnectionEvent.ControlData(
                            transport.generation,
                            offset,
                            promotedData,
                            fin,
                        ),
                    )
                ) {
                    closeOnActor()
                    return
                }
                if (closeRequested.get()) {
                    closeOnActor()
                }
            } catch (failure: Throwable) {
                if (closeRequested.get()) {
                    closeOnActor()
                } else {
                    fail(StreamingConnectionFailure.PROTOCOL_FAILED, failure)
                }
            } finally {
                if (promotedData !== bytes) {
                    Arrays.fill(promotedData, 0.toByte())
                }
            }
        }

        /**
         * Match and consume one complete Host response.
         *
         * <p>Correlation ownership survives native send completion. GET_HOST_INFO is decoded by the
         * shared strict schema, checked against the authenticated admission, committed to the durable
         * authorization store, and only then published as a typed acknowledgement. GET_DISPLAY_LIST
         * is decoded as one complete immutable snapshot. Canonical empty typed error responses are
         * published as typed statuses without closing the session.
         *
         * @param envelope Strict response envelope.
         * @param frame Complete preface-free response frame.
         */
        private fun handleControlFrame(
            envelope: StreamingControlEnvelope,
            frame: ByteArray,
        ) {
            if (envelope.flags == 4 && envelope.messageType == RemoteCursorUpdate.MESSAGE) {
                check(negotiatedDisplayExtensions and DisplayCatalogSnapshot.EXT_CURSOR != 0L &&
                    negotiatedDisplayExtensions and DisplayCatalogSnapshot.EXT_CURSOR_CHANNELS == 0L)
                val cursor = RemoteCursorUpdate.decode(frame)
                synchronized(terminalPublicationLock) {
                    if (retiredSessionWireIds.contains(cursor.wireId)) return
                    check(directSessionState == DirectSessionState.STREAMING &&
                        acceptedStartSession?.sessionWireId == cursor.wireId)
                }
                publishIfOpen(StreamingConnectionEvent.CursorUpdated(transport.generation, cursor))
                return
            }
            if (envelope.isRequest) {
                check(envelope.messageType == ProtocolV1Bridge.MESSAGE_PING) {
                    "Host sent an unsupported Control request"
                }
                val token = decodePingToken(envelope, frame)
                try {
                    synchronized(terminalPublicationLock) {
                        check(pendingHostPings.size < MAX_PENDING_HOST_PINGS) {
                            "Too many unanswered Host PING requests"
                        }
                        check(
                            !hasHostRequestCorrelation ||
                                java.lang.Long.compareUnsigned(
                                    envelope.correlationId,
                                    lastHostRequestCorrelation,
                                ) > 0,
                        ) {
                            "Host request correlation is duplicate or not monotonic"
                        }
                        pendingHostPings[envelope.correlationId] = token.clone()
                        lastHostRequestCorrelation = envelope.correlationId
                        hasHostRequestCorrelation = true
                    }
                    check(
                        publishIfOpen(
                            StreamingConnectionEvent.HostPingRequest(
                                transport.generation,
                                envelope.correlationId,
                                token,
                            ),
                        ),
                    ) {
                        "Host PING request lost its open actor"
                    }
                } finally {
                    Arrays.fill(token, 0.toByte())
                }
                return
            }
            val expectedResponse =
                synchronized(terminalPublicationLock) {
                    pendingResponses[envelope.correlationId]
                }
            check(expectedResponse?.messageType == envelope.messageType) {
                "Control response has an unknown, duplicate, or mismatched correlation"
            }
            synchronized(terminalPublicationLock) {
                lastControlReplyNanos = monotonicNanos()
                if (controlStallStartNanos != null) {
                    controlStallStartNanos = null
                    scheduleControlCheckLocked(CONTROL_PROBE_INTERVAL_NANOS)
                }
            }
            if (expectedResponse === PendingResponse.Ping) {
                check(envelope.isSuccessfulResponse && envelope.payloadLength == 0) {
                    "Control PING did not receive the empty echo"
                }
                synchronized(terminalPublicationLock) { pendingResponses.remove(envelope.correlationId) }
                return
            }

            if (envelope.isErrorResponse) {
                check(
                    expectedResponse is PendingResponse.DisplayCatalog ||
                        expectedResponse is PendingResponse.StartSession ||
                        expectedResponse is PendingResponse.SessionReady ||
                        expectedResponse is PendingResponse.PrepareReplacement ||
                        expectedResponse is PendingResponse.CommitReplacement ||
                        expectedResponse is PendingResponse.CancelReplacement ||
                        expectedResponse is PendingResponse.RequestIdr,
                ) {
                    "Only typed requests expose non-success responses"
                }
                check(envelope.payloadLength == 0) {
                    "Typed error response payload must be empty"
                }
                val status =
                    checkNotNull(ProtocolV1FailureStatus.fromWireValue(envelope.status)) {
                        "Typed error response status is undefined"
                    }
                if (expectedResponse is PendingResponse.SessionReady) {
                    check(
                        status == ProtocolV1FailureStatus.INVALID_STATE ||
                            status == ProtocolV1FailureStatus.INVALID_MESSAGE ||
                            status == ProtocolV1FailureStatus.CONFLICT,
                    ) {
                        "SESSION_READY response status is not legal for this request"
                    }
                }
                if (expectedResponse is PendingResponse.RequestIdr) {
                    check(
                        status == ProtocolV1FailureStatus.INVALID_STATE ||
                            status == ProtocolV1FailureStatus.INVALID_MESSAGE ||
                            status == ProtocolV1FailureStatus.UNSUPPORTED_MESSAGE ||
                            status == ProtocolV1FailureStatus.PERMISSION_DENIED ||
                            status == ProtocolV1FailureStatus.CONFLICT,
                    ) {
                        "REQUEST_IDR response status is not legal for this request"
                    }
                }
                if (expectedResponse is PendingResponse.PrepareReplacement) {
                    check(
                        status == ProtocolV1FailureStatus.CONFLICT ||
                            status == ProtocolV1FailureStatus.INVALID_MESSAGE ||
                            status == ProtocolV1FailureStatus.PERMISSION_DENIED ||
                            status == ProtocolV1FailureStatus.INVALID_STATE ||
                            status == ProtocolV1FailureStatus.NOT_FOUND ||
                            status == ProtocolV1FailureStatus.RESOURCE_EXHAUSTED ||
                            status == ProtocolV1FailureStatus.UNSUPPORTED_CONFIG ||
                            status == ProtocolV1FailureStatus.INTERNAL,
                    ) {
                        "Replacement preparation status is not legal for this request"
                    }
                }
                if (expectedResponse is PendingResponse.CommitReplacement ||
                    expectedResponse is PendingResponse.CancelReplacement
                ) {
                    check(
                        status == ProtocolV1FailureStatus.CONFLICT ||
                            status == ProtocolV1FailureStatus.INVALID_MESSAGE ||
                            status == ProtocolV1FailureStatus.PERMISSION_DENIED ||
                            status == ProtocolV1FailureStatus.INTERNAL,
                    ) {
                        "Replacement completion status is not legal for this request"
                    }
                }
                val resetAudioReceiver =
                    expectedResponse is PendingResponse.SessionReady &&
                        isCapabilityNegotiated(
                            StreamingAdmissionResponse.CAPABILITY_AUDIO_DATAGRAM,
                        )
                synchronized(terminalPublicationLock) {
                    check(
                        pendingResponses.remove(envelope.correlationId) === expectedResponse,
                    ) {
                        "Typed error correlation ownership changed"
                    }
                    when (expectedResponse) {
                        is PendingResponse.StartSession -> {
                            check(directSessionState == DirectSessionState.START_PENDING) {
                                "START_SESSION error arrived outside its pending state"
                            }
                            acceptedStartSession = null
                            directSessionState = DirectSessionState.IDLE
                        }

                        is PendingResponse.SessionReady -> {
                            check(directSessionState == DirectSessionState.READY_PENDING) {
                                "SESSION_READY error arrived outside its pending state"
                            }
                            cursorStates.remove(expectedResponse.request.sessionWireId)
                            clearDeferredAudioLocked()
                            clearDeferredVideoLocked()
                            directSessionState = DirectSessionState.STARTING
                        }

                        is PendingResponse.PrepareReplacement -> {
                            check(
                                replacementState == ReplacementState.PREPARE_PENDING &&
                                    preparedReplacement == null,
                            ) {
                                "Replacement preparation error arrived outside its pending state"
                            }
                            replacementState = ReplacementState.IDLE
                        }

                        is PendingResponse.CommitReplacement -> {
                            val prepared =
                                checkNotNull(preparedReplacement) {
                                    "Replacement commit error lost its prepared transaction"
                                }
                            check(
                                replacementState == ReplacementState.COMMIT_PENDING &&
                                    prepared.response === expectedResponse.preparation &&
                                    acceptedStartSession === expectedResponse.predecessor &&
                                    preparedSessionReadyRequest?.hasSameWireSelection(
                                        expectedResponse.request,
                                    ) == true,
                            ) {
                                "Replacement commit error arrived outside its pending state"
                            }
                            check(cancelPreparedMediaReceiveGenerationLocked()) {
                                "Native media generation rejected replacement error rollback"
                            }
                            restoreCommitButtonsLocked(expectedResponse.predecessor)
                            if (status == ProtocolV1FailureStatus.CONFLICT) {
                                clearPreparedReplacementLocked()
                            } else {
                                replacementState = ReplacementState.PREPARED
                                rearmReplacementDeadlineLocked(prepared)
                            }
                        }

                        is PendingResponse.CancelReplacement -> {
                            val prepared =
                                checkNotNull(preparedReplacement) {
                                    "Replacement cancellation error lost its transaction"
                                }
                            check(
                                replacementState == ReplacementState.CANCEL_PENDING &&
                                    prepared.response === expectedResponse.preparation,
                            ) {
                                "Replacement cancellation error arrived outside its pending state"
                            }
                            check(cancelPreparedMediaReceiveGenerationLocked()) {
                                "Native media generation rejected replacement cancellation cleanup"
                            }
                            clearDeferredAudioLocked()
                            clearDeferredVideoLocked()
                            clearPreparedReplacementLocked()
                        }

                        is PendingResponse.RequestIdr -> {
                            check(
                                videoRecoveryState ==
                                    VideoRecoveryState.REQUEST_PENDING ||
                                    videoRecoveryState ==
                                    VideoRecoveryState.REQUEST_PENDING_IDR_ACCEPTED,
                            ) {
                                "REQUEST_IDR error arrived outside its pending state"
                            }
                            check(
                                videoRecoveryCorrelationId ==
                                    envelope.correlationId,
                            ) {
                                "REQUEST_IDR error correlation changed"
                            }
                            videoRecoveryState = VideoRecoveryState.IDLE
                            videoRecoveryCorrelationId = null
                            videoRecoveryReissueRequested = false
                        }

                        else -> {
                            Unit
                        }
                    }
                }
                if (resetAudioReceiver) {
                    check(
                        transport.resetActiveMediaReceiveGeneration(
                            expectedResponse.request.sessionWireId,
                        ),
                    ) {
                        "Native media generation rejected SESSION_READY retry reset"
                    }
                }
                val event =
                    when (expectedResponse) {
                        is PendingResponse.DisplayCatalog -> {
                            StreamingConnectionEvent.DisplayCatalogRequestFailed(
                                transport.generation,
                                envelope.correlationId,
                                status,
                            )
                        }

                        is PendingResponse.StartSession -> {
                            StreamingConnectionEvent.StartSessionRequestFailed(
                                transport.generation,
                                expectedResponse.request,
                                envelope.correlationId,
                                status,
                            )
                        }

                        is PendingResponse.SessionReady -> {
                            StreamingConnectionEvent.SessionReadyRequestFailed(
                                transport.generation,
                                expectedResponse.request,
                                envelope.correlationId,
                                status,
                            )
                        }

                        is PendingResponse.PrepareReplacement -> {
                            StreamingConnectionEvent.SessionReplacementPrepareRequestFailed(
                                transport.generation,
                                expectedResponse.request.successor,
                                envelope.correlationId,
                                status,
                            )
                        }

                        is PendingResponse.CommitReplacement -> {
                            StreamingConnectionEvent.SessionReplacementCommitRequestFailed(
                                transport.generation,
                                expectedResponse.preparation,
                                expectedResponse.request,
                                envelope.correlationId,
                                status,
                            )
                        }

                        is PendingResponse.CancelReplacement -> {
                            StreamingConnectionEvent.SessionReplacementCancelRequestFailed(
                                transport.generation,
                                expectedResponse.preparation,
                                envelope.correlationId,
                                status,
                            )
                        }

                        is PendingResponse.RequestIdr -> {
                            StreamingConnectionEvent.RequestIdrRequestFailed(
                                transport.generation,
                                expectedResponse.request,
                                envelope.correlationId,
                                status,
                            )
                        }

                        else -> {
                            error("Unexpected typed response owner")
                        }
                    }
                check(publishIfOpen(event)) {
                    "Typed error status lost its open actor"
                }
                return
            }
            check(envelope.isSuccessfulResponse) {
                "Host sent an unexpected notification"
            }

            if (expectedResponse is PendingResponse.StartSession) {
                val response = controlCodec.decodeStartSessionResponse(frame)
                check(response.correlationId == envelope.correlationId) {
                    "START_SESSION decoders disagree about correlation"
                }
                check(expectedResponse.request.accepts(response)) {
                    "START_SESSION response violates the originating request"
                }
                synchronized(terminalPublicationLock) {
                    check(directSessionState == DirectSessionState.START_PENDING) {
                        "START_SESSION success arrived outside its pending state"
                    }
                    check(
                        pendingResponses.remove(envelope.correlationId) === expectedResponse,
                    ) {
                        "START_SESSION correlation ownership changed during decode"
                    }
                    acceptedStartSession = response
                    directSessionState = DirectSessionState.STARTING
                }
                check(
                    publishIfOpen(
                        StreamingConnectionEvent.StartSessionSucceeded(
                            transport.generation,
                            expectedResponse.request,
                            response,
                        ),
                    ),
                ) {
                    "START_SESSION success lost its open actor"
                }
                return
            }

            if (expectedResponse is PendingResponse.PrepareReplacement) {
                val response = controlCodec.decodePrepareSessionReplacementResponse(frame)
                check(
                    response.correlationId == envelope.correlationId &&
                        response.successor.correlationId == envelope.correlationId,
                ) {
                    "Replacement preparation decoders disagree about correlation"
                }
                val predecessor =
                    checkNotNull(acceptedStartSession) {
                        "Replacement preparation lost its active predecessor"
                    }
                check(
                    expectedResponse.request.matchesPredecessor(predecessor) &&
                        expectedResponse.request.successor.accepts(response.successor) &&
                        hasFreshReplacementIdentities(predecessor, response),
                ) {
                    "Replacement preparation violates its originating transaction"
                }
                val prepared =
                    PreparedReplacement(
                        expectedResponse.request.successor,
                        response,
                        monotonicNanos(),
                        TimeUnit.MILLISECONDS.toNanos(response.commitLifetimeMillis),
                    )
                synchronized(terminalPublicationLock) {
                    check(
                        replacementState == ReplacementState.PREPARE_PENDING &&
                            preparedReplacement == null,
                    ) {
                        "Replacement preparation success arrived outside its pending state"
                    }
                    check(
                        pendingResponses.remove(envelope.correlationId) === expectedResponse,
                    ) {
                        "Replacement preparation correlation ownership changed"
                    }
                    preparedReplacement = prepared
                    replacementState = ReplacementState.PREPARED
                    rearmReplacementDeadlineLocked(prepared)
                }
                check(
                    publishIfOpen(
                        StreamingConnectionEvent.SessionReplacementPrepared(
                            transport.generation,
                            prepared.request,
                            response,
                        ),
                    ),
                ) {
                    "Replacement preparation success lost its open actor"
                }
                return
            }

            if (expectedResponse is PendingResponse.SessionReady) {
                check(envelope.payloadLength == 0) {
                    "SESSION_READY success payload must be empty"
                }
                val inputNegotiated =
                    isCapabilityNegotiated(
                        StreamingAdmissionResponse.CAPABILITY_REALTIME_INPUT_DATAGRAM,
                    ) &&
                        binding.observedAcl and
                        HostSecurityBinding.ACL_PERMISSION_SEND_INPUT != 0L
                if (inputNegotiated) {
                    check(
                        transport.configureDirectInputSender(
                            DirectInputSendConfig(
                                expectedResponse.request.sessionWireId,
                                realtimeInputEnabled = true,
                            ),
                        ),
                    ) {
                        "Native direct-display input sender rejected SESSION_READY"
                    }
                }
                synchronized(terminalPublicationLock) {
                    check(directSessionState == DirectSessionState.READY_PENDING) {
                        "SESSION_READY success arrived outside its pending state"
                    }
                    check(
                        pendingResponses.remove(envelope.correlationId) ===
                            expectedResponse,
                    ) {
                        "SESSION_READY correlation ownership changed"
                    }
                    directInputSenderReady = inputNegotiated
                    nextInputSequence = FIRST_INPUT_SEQUENCE
                    directSessionState = DirectSessionState.STREAMING
                    lastControlReplyNanos = monotonicNanos()
                    scheduleControlCheckLocked(CONTROL_PROBE_INTERVAL_NANOS)
                }
                startMicrophoneIfNegotiated(expectedResponse.request.sessionWireId)
                check(
                    publishIfOpen(
                        StreamingConnectionEvent.SessionReadySucceeded(
                            transport.generation,
                            expectedResponse.request,
                            envelope.correlationId,
                        ),
                    ),
                ) {
                    "SESSION_READY success lost its open actor"
                }
                publishDeferredCursor(expectedResponse.request.sessionWireId)
                if (!publishDeferredAudioPcmBlocks() ||
                    !publishDeferredVideoAccessUnits()
                ) {
                    fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
                }
                return
            }

            if (expectedResponse is PendingResponse.CommitReplacement) {
                check(envelope.payloadLength == 0) {
                    "Replacement commit success payload must be empty"
                }
                val inputNegotiated =
                    isCapabilityNegotiated(
                        StreamingAdmissionResponse.CAPABILITY_REALTIME_INPUT_DATAGRAM,
                    ) &&
                        binding.observedAcl and
                        HostSecurityBinding.ACL_PERMISSION_SEND_INPUT != 0L
                var successorRecoveryRequired = false
                val committedEvent =
                    synchronized(terminalPublicationLock) {
                        val prepared =
                            checkNotNull(preparedReplacement) {
                                "Replacement commit success lost its transaction"
                            }
                        check(
                            replacementState == ReplacementState.COMMIT_PENDING &&
                                prepared.response === expectedResponse.preparation &&
                                acceptedStartSession === expectedResponse.predecessor &&
                                preparedSessionReadyRequest?.hasSameWireSelection(
                                    expectedResponse.request,
                                ) == true &&
                                preparedMediaReceiveGenerationInstalled,
                        ) {
                            "Replacement commit success arrived outside its pending state"
                        }
                        check(
                            pendingResponses.remove(envelope.correlationId) === expectedResponse,
                        ) {
                            "Replacement commit correlation ownership changed"
                        }
                        check(
                            transport.promotePreparedMediaReceiveGeneration(
                                expectedResponse.request.sessionWireId,
                            ),
                        ) {
                            "Native media generation rejected irreversible replacement promotion"
                        }
                        val inputTransition =
                            if (inputNegotiated) {
                                transport.replaceDirectInputSender(
                                    expectedResponse.predecessor.sessionWireId,
                                    DirectInputSendConfig(
                                        expectedResponse.request.sessionWireId,
                                        realtimeInputEnabled = true,
                                    ),
                                )
                            } else {
                                DirectInputSenderTransition.READY
                            }
                        check(inputTransition != DirectInputSenderTransition.REJECTED) {
                            "Native input generation rejected irreversible replacement promotion"
                        }

                        rememberRetiredSessionWireIdLocked(
                            expectedResponse.predecessor.sessionWireId,
                        )
                        heldPointerButtons.clear()
                        commitButtonChanges.clear()
                        acceptedStartSession = expectedResponse.preparation.successor
                        configuredSessionReadyRequest = expectedResponse.request
                        activeMaximumVideoAccessUnitBytes =
                            expectedResponse.request.maximumVideoAccessUnitBytes
                        activeVideoPipelineBytes = preparedVideoPipelineBytes
                        preparedVideoPipelineBytes = 0
                        preparedMediaReceiveGenerationInstalled = false
                        directInputSenderReady =
                            inputNegotiated &&
                            inputTransition == DirectInputSenderTransition.READY
                        nextInputSequence = FIRST_INPUT_SEQUENCE
                        videoRecoveryState = VideoRecoveryState.IDLE
                        videoRecoveryCorrelationId = null
                        videoRecoveryReissueRequested = false
                        successorRecoveryRequired = preparedVideoRecoveryRequired
                        preparedVideoRecoveryRequired = false
                        preparedReplacement = null
                        preparedSessionReadyRequest = null
                        replacementState =
                            if (inputNegotiated &&
                                inputTransition == DirectInputSenderTransition.RETIRING
                            ) {
                                ReplacementState.COMMITTED_INPUT_RETIRING
                            } else {
                                ReplacementState.IDLE
                            }
                        restoreActiveMediaBudgetsLocked()
                        StreamingConnectionEvent.SessionReplacementCommitted(
                            transport.generation,
                            expectedResponse.predecessor,
                            expectedResponse.preparation,
                            expectedResponse.request,
                            envelope.correlationId,
                            directInputSenderReady,
                        )
                    }
                check(publishIfOpen(committedEvent)) {
                    "Replacement commit success lost its open actor"
                }
                publishDeferredCursor(expectedResponse.request.sessionWireId)
                if (!publishDeferredAudioPcmBlocks() ||
                    !publishDeferredVideoAccessUnits()
                ) {
                    fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
                    return
                }
                if (successorRecoveryRequired && requestFreshIdr() == null) {
                    fail(StreamingConnectionFailure.MEDIA_PIPELINE_OVERFLOW, null)
                }
                return
            }

            if (expectedResponse is PendingResponse.CancelReplacement) {
                check(envelope.payloadLength == 0) {
                    "Replacement cancellation success payload must be empty"
                }
                val cancelledEvent =
                    synchronized(terminalPublicationLock) {
                        val prepared =
                            checkNotNull(preparedReplacement) {
                                "Replacement cancellation success lost its transaction"
                            }
                        check(
                            replacementState == ReplacementState.CANCEL_PENDING &&
                                prepared.response === expectedResponse.preparation,
                        ) {
                            "Replacement cancellation success arrived outside its pending state"
                        }
                        check(
                            pendingResponses.remove(envelope.correlationId) === expectedResponse,
                        ) {
                            "Replacement cancellation correlation ownership changed"
                        }
                        check(cancelPreparedMediaReceiveGenerationLocked()) {
                            "Native media generation rejected replacement cancellation"
                        }
                        clearDeferredAudioLocked()
                        clearDeferredVideoLocked()
                        clearPreparedReplacementLocked()
                        StreamingConnectionEvent.SessionReplacementCancelled(
                            transport.generation,
                            expectedResponse.preparation,
                            envelope.correlationId,
                        )
                    }
                check(publishIfOpen(cancelledEvent)) {
                    "Replacement cancellation success lost its open actor"
                }
                return
            }

            if (expectedResponse is PendingResponse.RequestIdr) {
                val response = controlCodec.decodeRequestIdrResponse(frame)
                check(response.correlationId == envelope.correlationId) {
                    "REQUEST_IDR decoders disagree about correlation"
                }
                check(
                    response.selectedRepair == QuicVideoRepair.IDR &&
                        expectedResponse.request.preferredRepair ==
                        QuicVideoRepair.IDR,
                ) {
                    "REQUEST_IDR Host selected an unsupported repair"
                }
                val reissueAfterResponse =
                    synchronized(terminalPublicationLock) {
                        check(
                            pendingResponses.remove(envelope.correlationId) ===
                                expectedResponse,
                        ) {
                            "REQUEST_IDR correlation ownership changed"
                        }
                        check(
                            videoRecoveryCorrelationId ==
                                envelope.correlationId,
                        ) {
                            "REQUEST_IDR state correlation changed"
                        }
                        when (videoRecoveryState) {
                            VideoRecoveryState.REQUEST_PENDING -> {
                                if (videoRecoveryReissueRequested) {
                                    videoRecoveryState = VideoRecoveryState.IDLE
                                    videoRecoveryCorrelationId = null
                                    videoRecoveryReissueRequested = false
                                    true
                                } else {
                                    videoRecoveryState =
                                        VideoRecoveryState.AWAITING_IDR
                                    false
                                }
                            }

                            VideoRecoveryState.REQUEST_PENDING_IDR_ACCEPTED -> {
                                val reissue = videoRecoveryReissueRequested
                                videoRecoveryState = VideoRecoveryState.IDLE
                                videoRecoveryCorrelationId = null
                                videoRecoveryReissueRequested = false
                                reissue
                            }

                            VideoRecoveryState.IDLE,
                            VideoRecoveryState.AWAITING_IDR,
                            -> {
                                error("REQUEST_IDR success arrived outside its pending state")
                            }
                        }
                    }
                check(
                    publishIfOpen(
                        StreamingConnectionEvent.RequestIdrSucceeded(
                            transport.generation,
                            expectedResponse.request,
                            response,
                        ),
                    ),
                ) {
                    "REQUEST_IDR success lost its open actor"
                }
                if (reissueAfterResponse && requestIdr() == null) {
                    fail(StreamingConnectionFailure.MEDIA_PIPELINE_OVERFLOW, null)
                }
                return
            }

            if (expectedResponse === PendingResponse.HostInfo) {
                val response = controlCodec.decodeHostInfoResponse(frame)
                check(response.correlationId == envelope.correlationId) {
                    "GET_HOST_INFO decoders disagree about correlation"
                }
                val responseHostId = response.hostId
                try {
                    check(MessageDigest.isEqual(binding.hostId, responseHostId)) {
                        "GET_HOST_INFO Host ID does not match the authenticated binding"
                    }
                    check(response.capabilityBits == admittedHostCapabilities) {
                        "GET_HOST_INFO capabilities changed after authenticated admission"
                    }
                    val updated =
                        authorizationUpdater.update(
                            responseHostId,
                            response.authorizationGeneration,
                            response.aclPermissionBits,
                            response.instanceVisibility,
                        )
                    val updatedHostId = updated.hostId
                    try {
                        check(
                            MessageDigest.isEqual(responseHostId, updatedHostId) &&
                                updated.observedAuthorizationGeneration ==
                                response.authorizationGeneration &&
                                updated.observedAcl == response.aclPermissionBits &&
                                updated.instanceVisibility == response.instanceVisibility,
                        ) {
                            "Durable authorization update returned a different Host snapshot"
                        }
                    } finally {
                        Arrays.fill(updatedHostId, 0.toByte())
                    }
                } finally {
                    Arrays.fill(responseHostId, 0.toByte())
                }
                synchronized(terminalPublicationLock) {
                    check(
                        pendingResponses.remove(envelope.correlationId) ===
                            PendingResponse.HostInfo,
                    ) {
                        "GET_HOST_INFO correlation ownership changed during persistence"
                    }
                }
                check(
                    publishIfOpen(
                        StreamingConnectionEvent.HostInfoUpdated(
                            transport.generation,
                            response,
                        ),
                    ),
                ) {
                    "GET_HOST_INFO acknowledgement lost its open actor"
                }
                return
            }

            if (expectedResponse is PendingResponse.DisplayCatalog) {
                val snapshot = if (expectedResponse.offered != 0L) {
                    DisplayCatalogExtensions.decodeResponse(frame, expectedResponse.offered, controlCodec::decodeGetDisplayListResponse)
                } else {
                    controlCodec.decodeGetDisplayListResponse(frame)
                }
                if (snapshot.extensionBits and DisplayCatalogSnapshot.EXT_CAPTURED_POINTER != 0L) {
                    check(isCapabilityNegotiated(StreamingAdmissionResponse.CAPABILITY_POINTER_INPUT))
                    check(isCapabilityNegotiated(StreamingAdmissionResponse.CAPABILITY_REALTIME_INPUT_DATAGRAM))
                }
                check(snapshot.extensionBits and DisplayCatalogSnapshot.EXT_VIRTUAL_DISPLAY != 0L ||
                    snapshot.displays.none { it.flags and QuicDisplayTarget.FLAG_VIRTUAL != 0 })
                check(snapshot.correlationId == envelope.correlationId) {
                    "GET_DISPLAY_LIST decoders disagree about correlation"
                }
                synchronized(terminalPublicationLock) {
                    check(
                        pendingResponses.remove(envelope.correlationId) === expectedResponse,
                    ) {
                        "GET_DISPLAY_LIST correlation ownership changed during decode"
                    }
                    check(!displayCatalogConfirmed || negotiatedDisplayExtensions == snapshot.extensionBits)
                    negotiatedDisplayExtensions = snapshot.extensionBits
                    displayCatalogConfirmed = true
                }
                check(
                    publishIfOpen(
                        StreamingConnectionEvent.DisplayCatalogReceived(
                            transport.generation,
                            snapshot,
                        ),
                    ),
                ) {
                    "GET_DISPLAY_LIST snapshot lost its open actor"
                }
                return
            }

            synchronized(terminalPublicationLock) {
                check(pendingResponses.remove(envelope.correlationId) === expectedResponse) {
                    "Control response correlation ownership changed"
                }
            }
        }

        /**
         * Decode the complete canonical PING request payload.
         *
         * @param envelope Validated request envelope.
         * @param frame Complete request frame.
         * @return Empty or independently owned 1-32 byte token.
         */
        private fun decodePingToken(
            envelope: StreamingControlEnvelope,
            frame: ByteArray,
        ): ByteArray {
            check(frame.size == CONTROL_MESSAGE_ENVELOPE_BYTES + envelope.payloadLength) {
                "PING frame length does not match its envelope"
            }
            if (envelope.payloadLength == 0) {
                return ByteArray(0)
            }
            check(
                envelope.payloadLength in (CONTROL_TLV_HEADER_BYTES + 1)..(CONTROL_TLV_HEADER_BYTES + MAXIMUM_PING_TOKEN_BYTES),
            ) {
                "PING token payload is outside protocol limits"
            }
            val payloadOffset = CONTROL_MESSAGE_ENVELOPE_BYTES
            val fieldId = readUnsignedShort(frame, payloadOffset)
            val fieldFlags = readUnsignedShort(frame, payloadOffset + 2)
            val fieldLength = readInt(frame, payloadOffset + 4)
            check(
                fieldId == PING_TOKEN_FIELD_ID &&
                    fieldFlags == 0 &&
                    fieldLength in 1..MAXIMUM_PING_TOKEN_BYTES &&
                    CONTROL_TLV_HEADER_BYTES + fieldLength == envelope.payloadLength,
            ) {
                "PING token field is not canonical"
            }
            return frame.copyOfRange(
                payloadOffset + CONTROL_TLV_HEADER_BYTES,
                frame.size,
            )
        }

        private fun readUnsignedShort(
            bytes: ByteArray,
            offset: Int,
        ): Int =
            ((bytes[offset].toInt() and 0xff) shl 8) or
                (bytes[offset + 1].toInt() and 0xff)

        private fun readInt(
            bytes: ByteArray,
            offset: Int,
        ): Int =
            ((bytes[offset].toInt() and 0xff) shl 24) or
                ((bytes[offset + 1].toInt() and 0xff) shl 16) or
                ((bytes[offset + 2].toInt() and 0xff) shl 8) or
                (bytes[offset + 3].toInt() and 0xff)

        /**
         * Test whether the public non-blocking send boundary may reserve another write.
         *
         * @return Whether READY remains published and local FIN has not been requested.
         */
        private fun canAcceptOutboundLocked(): Boolean =
            terminalClaim == TerminalClaim.NONE &&
                outboundApiReady &&
                !localFinRequested &&
                !closeRequested.get() &&
                state == State.READY

        // A correlated reply proves the peer's control loop is running even on a static
        // desktop. QUIC ACKs, video and cursor traffic do not prove that stream 0 works.
        private fun scheduleControlCheckLocked(delayNanos: Long) {
            val generation = ++controlCheckGeneration
            controlCheck?.cancel(false)
            controlCheck = scheduler.schedule(
                { submitDeadline { checkControlOnActor(generation) } },
                delayNanos,
                TimeUnit.NANOSECONDS,
            )
        }

        private fun checkControlOnActor(generation: Long) {
            try {
                synchronized(terminalPublicationLock) {
                    if (generation != controlCheckGeneration || !canAcceptOutboundLocked() || controlFinReceived) return
                    if (directSessionState != DirectSessionState.STREAMING && pendingResponses.isEmpty()) {
                        controlCheck = null
                        controlStallStartNanos = null
                        return
                    }
                    val now = monotonicNanos()
                    val idleRemaining = CONTROL_PROBE_INTERVAL_NANOS - (now - lastControlReplyNanos)
                    if (idleRemaining > 0) {
                        scheduleControlCheckLocked(idleRemaining)
                        return
                    }
                    val started = controlStallStartNanos ?: now.also { controlStallStartNanos = it }
                    val remaining = CONTROL_RESPONSE_TIMEOUT_NANOS - (now - started)
                    if (remaining > 0) {
                        // An existing request already probes the lane. Reserve and queue a
                        // single empty PING only when the application has no unanswered work.
                        if (pendingResponses.isEmpty()) queueControlPingLocked()
                        scheduleControlCheckLocked(minOf(CONTROL_PROBE_INTERVAL_NANOS, remaining))
                        return
                    }
                }
                fail(StreamingConnectionFailure.CONTROL_TIMED_OUT, null)
            } catch (failure: Throwable) {
                if (isFatal(failure)) throw failure
                fail(StreamingConnectionFailure.PROTOCOL_FAILED, failure)
            }
        }

        private fun queueControlPingLocked() {
            val id = allocateCorrelationIdLocked() ?: return
            val bytes = controlCodec.encodePingRequest(id)
            if (!reserveOutboundLocked(bytes, id, PendingResponse.Ping, fin = false)) {
                bytes.fill(0)
                return
            }
            val tag = outboundSends.values.last().tag
            if (!submitActor { submitOutboundOnActor(tag) }) discardOutboundLocked(tag)
        }

        /**
         * Allocate one correlation ID outside the proof/admission namespace.
         *
         * <p>Protocol-v1 request correlations in one sending direction are strictly monotonic.
         * Exhausting the positive 63-bit namespace therefore rejects further requests and requires a
         * new connection; it must never wrap and replay an older correlation.
         *
         * @return Next monotonic correlation ID, or `null` after namespace exhaustion.
         */
        private fun allocateCorrelationIdLocked(): Long? {
            val candidate = nextCorrelationId
            if (candidate < FIRST_CONTROL_CORRELATION_ID) {
                return null
            }
            nextCorrelationId =
                if (candidate == Long.MAX_VALUE) {
                    EXHAUSTED_CONTROL_CORRELATION_ID
                } else {
                    candidate + 1
                }
            return candidate
        }

        /**
         * Allocate one transport completion tag independent of protocol correlation IDs.
         *
         * @return Available positive tag other than the reserved proof tag, or `null`.
         */
        private fun allocateControlTagLocked(): Long? {
            repeat(MAX_PENDING_OUTBOUND_SENDS + 1) {
                val candidate = nextControlTag
                nextControlTag =
                    if (candidate == Long.MAX_VALUE) {
                        FIRST_CONTROL_SEND_TAG
                    } else {
                        candidate + 1
                    }
                if (candidate >= FIRST_CONTROL_SEND_TAG && !outboundSends.containsKey(candidate)) {
                    return candidate
                }
            }
            return null
        }

        /**
         * Validate one complete frame against the negotiated Host payload limit and charge it to the
         * logical send ledger.
         *
         * @param bytes Actor-owned encoded bytes, empty only for FIN.
         * @param correlationId Protocol correlation ID, or `null` for FIN.
         * @param expectedResponse Exact typed response ownership, or `null` for response/FIN.
         * @param fin Whether the write closes the local stream direction.
         * @return Whether count, byte, and tag bounds admitted the write.
         */
        private fun reserveOutboundLocked(
            bytes: ByteArray,
            correlationId: Long?,
            expectedResponse: PendingResponse?,
            fin: Boolean,
        ): Boolean {
            val invalidFrame =
                if (fin) {
                    bytes.isNotEmpty() ||
                        correlationId != null ||
                        expectedResponse != null
                } else {
                    correlationId == null ||
                        bytes.size < CONTROL_MESSAGE_ENVELOPE_BYTES ||
                        negotiatedMaximumControlPayload !in
                        (1..MAXIMUM_PROTOCOL_CONTROL_PAYLOAD_BYTES) ||
                        bytes.size - CONTROL_MESSAGE_ENVELOPE_BYTES >
                        negotiatedMaximumControlPayload
                }
            if (invalidFrame ||
                outboundSends.size >= MAX_PENDING_OUTBOUND_SENDS ||
                (
                    expectedResponse != null &&
                        pendingResponses.size >= MAX_PENDING_RESPONSES
                ) ||
                (
                    expectedResponse != null &&
                        pendingResponses.containsKey(correlationId)
                ) ||
                bytes.size > MAX_PENDING_OUTBOUND_BYTES - pendingOutboundBytes ||
                (bytes.isEmpty() && !fin)
            ) {
                return false
            }
            val tag = allocateControlTagLocked() ?: return false
            outboundSends[tag] =
                PendingOutboundSend(
                    tag,
                    correlationId,
                    expectedResponse,
                    bytes,
                    fin,
                )
            if (expectedResponse != null) {
                pendingResponses[requireNotNull(correlationId)] = expectedResponse
                if (controlCheck == null) {
                    // Reconnecting clients can stall before SESSION_READY too. An idle
                    // catalog connection only needs a timer while a request is outstanding.
                    lastControlReplyNanos = monotonicNanos()
                    scheduleControlCheckLocked(CONTROL_PROBE_INTERVAL_NANOS)
                }
            }
            pendingOutboundBytes += bytes.size
            return true
        }

        /**
         * Submit one already-reserved write while serializing its send-versus-close boundary.
         *
         * @param tag Exact reserved transport completion tag.
         */
        private fun submitOutboundOnActor(tag: Long) {
            var rejected = false
            var shouldClose = false
            var submissionFailure: Throwable? = null
            var localReplacementFailure:
                StreamingConnectionEvent.SessionReplacementFailedLocally? = null
            synchronized(terminalPublicationLock) {
                val pending = outboundSends[tag]
                if (pending == null) {
                    shouldClose = closeRequested.get()
                } else if ((!outboundApiReady || closeRequested.get() || state != State.READY) &&
                    !pending.fin
                ) {
                    discardOutboundLocked(tag)
                    if (closeRequested.get()) {
                        shouldClose = true
                    } else {
                        rejected = true
                    }
                } else if (pending.fin &&
                    (!outboundApiReady || closeRequested.get() || state != State.READY)
                ) {
                    discardOutboundLocked(tag)
                    if (closeRequested.get()) {
                        shouldClose = true
                    } else {
                        rejected = true
                    }
                } else {
                    val receiverAccepted =
                        try {
                            configureMediaReceiversIfRequiredLocked(pending)
                        } catch (failure: Throwable) {
                            submissionFailure = failure
                            false
                        }
                    val sendAccepted =
                        if (!receiverAccepted) {
                            false
                        } else {
                            try {
                                transport.sendStream0(
                                    pending.bytes,
                                    pending.fin,
                                    pending.tag,
                                )
                            } catch (failure: Throwable) {
                                submissionFailure = failure
                                false
                            }
                        }
                    if (sendAccepted) {
                        if (pending.fin) {
                            localFinSubmitted = true
                        }
                    } else {
                        discardOutboundLocked(tag)
                        val replacementOwner = pending.expectedResponse
                        if (replacementOwner === PendingResponse.Ping && submissionFailure == null) {
                            // Local native send pressure has not tested the peer.
                            // The next bounded retry shares the original round's deadline.
                        } else if (submissionFailure == null &&
                            (
                                replacementOwner is PendingResponse.PrepareReplacement ||
                                    replacementOwner is PendingResponse.CommitReplacement ||
                                    replacementOwner is PendingResponse.CancelReplacement
                            )
                        ) {
                            try {
                                localReplacementFailure =
                                    rollbackRejectedReplacementSubmissionLocked(
                                        replacementOwner,
                                        requireNotNull(pending.correlationId),
                                        if (!receiverAccepted &&
                                            replacementOwner is
                                                PendingResponse.CommitReplacement
                                        ) {
                                            SessionReplacementLocalFailureReason.MEDIA_RECEIVER_REJECTED
                                        } else {
                                            SessionReplacementLocalFailureReason.CONTROL_SEND_REJECTED
                                        },
                                    )
                            } catch (failure: Throwable) {
                                submissionFailure = failure
                                rejected = true
                            }
                        } else {
                            rejected = true
                        }
                    }
                }
            }
            if (shouldClose) {
                closeOnActor()
            } else if (localReplacementFailure != null) {
                check(publishIfOpen(requireNotNull(localReplacementFailure))) {
                    "Local replacement rejection lost its open actor"
                }
            } else if ((rejected || submissionFailure != null) &&
                state != State.FAILED &&
                state != State.CLOSED
            ) {
                try {
                    fail(StreamingConnectionFailure.PROTOCOL_FAILED, submissionFailure)
                } finally {
                    submissionFailure?.takeIf { isFatal(it) }?.let {
                        val callerCleanupRequired =
                            synchronized(terminalPublicationLock) {
                                terminalClaim == TerminalClaim.CALLER_CLOSE &&
                                    state != State.CLOSED
                            }
                        if (callerCleanupRequired) {
                            try {
                                closeOnActor()
                            } catch (cleanupFailure: Throwable) {
                                appendFailure(it, cleanupFailure)
                            }
                        }
                        throw it
                    }
                }
            }
        }

        /**
         * Roll back one normal pre-commit native rejection without interrupting the predecessor.
         *
         * @param response Exact replacement response owner removed from the send ledger.
         * @param correlationId Reserved correlation whose frame was not accepted by native Control.
         * @param reason Stable local rejection boundary.
         * @return Client-visible nonterminal replacement failure.
         */
        private fun rollbackRejectedReplacementSubmissionLocked(
            response: PendingResponse,
            correlationId: Long,
            reason: SessionReplacementLocalFailureReason,
        ): StreamingConnectionEvent.SessionReplacementFailedLocally {
            val stage: SessionReplacementStage
            val request: StartSessionRequest
            when (response) {
                is PendingResponse.PrepareReplacement -> {
                    check(
                        replacementState == ReplacementState.PREPARE_PENDING &&
                            preparedReplacement == null,
                    ) {
                        "Rejected replacement preparation lost its pending state"
                    }
                    stage = SessionReplacementStage.PREPARE
                    request = response.request.successor
                    replacementState = ReplacementState.IDLE
                }

                is PendingResponse.CommitReplacement -> {
                    val prepared =
                        checkNotNull(preparedReplacement) {
                            "Rejected replacement commit lost its prepared transaction"
                        }
                    check(
                        replacementState == ReplacementState.COMMIT_PENDING &&
                            prepared.response === response.preparation,
                    ) {
                        "Rejected replacement commit lost its pending state"
                    }
                    check(cancelPreparedMediaReceiveGenerationLocked()) {
                        "Native media generation rejected local commit rollback"
                    }
                    restoreCommitButtonsLocked(response.predecessor)
                    stage = SessionReplacementStage.COMMIT
                    request = prepared.request
                    replacementState = ReplacementState.PREPARED
                    rearmReplacementDeadlineLocked(prepared)
                }

                is PendingResponse.CancelReplacement -> {
                    val prepared =
                        checkNotNull(preparedReplacement) {
                            "Rejected replacement cancellation lost its prepared transaction"
                        }
                    check(
                        replacementState == ReplacementState.CANCEL_PENDING &&
                            prepared.response === response.preparation,
                    ) {
                        "Rejected replacement cancellation lost its pending state"
                    }
                    stage = SessionReplacementStage.CANCEL
                    request = prepared.request
                    replacementState = ReplacementState.PREPARED
                    rearmReplacementDeadlineLocked(prepared)
                }

                else -> {
                    error("Only replacement response owners may roll back locally")
                }
            }
            return StreamingConnectionEvent.SessionReplacementFailedLocally(
                transport.generation,
                stage,
                request,
                correlationId,
                reason,
            )
        }

        /**
         * Install the exact negotiated media receive contexts before the first SESSION_READY write.
         *
         * <p>A legal retry may use a new immutable request object, but every wire-selected identifier
         * and packet limit must remain exactly equal because the native receiver is configured only
         * once for the Stream Session.
         *
         * @param pending Actor-owned outbound write.
         * @return Whether no receiver was needed or the exact receiver is active.
         */
        private fun configureMediaReceiversIfRequiredLocked(pending: PendingOutboundSend): Boolean =
            when (val response = pending.expectedResponse) {
                is PendingResponse.SessionReady -> {
                    configureInitialMediaReceiversLocked(response)
                }

                is PendingResponse.CommitReplacement -> {
                    configurePreparedMediaReceiversLocked(response)
                }

                else -> {
                    true
                }
            }

        /**
         * Install the first active receive generation before initial SESSION_READY submission.
         *
         * @param ready Exact readiness response owner.
         * @return Whether the same selection was already installed or native accepted it.
         */
        private fun configureInitialMediaReceiversLocked(ready: PendingResponse.SessionReady): Boolean {
            val alreadyConfigured = configuredSessionReadyRequest
            if (alreadyConfigured != null) {
                return alreadyConfigured.hasSameWireSelection(ready.request)
            }
            val proposal = acceptedStartSession ?: return false
            if (
                directSessionState != DirectSessionState.READY_PENDING ||
                !ready.request.matches(proposal) ||
                !proposal.video.codec.supportsDirectDisplayProfile(proposal.video.profile)
            ) {
                return false
            }
            val config = createMediaReceiveGenerationConfig(proposal, ready.request)
            val maximumPipelineBytes =
                VideoReceiveLimits.requiredPipelineBytes(
                    ready.request.maximumVideoAccessUnitBytes,
                )
            activeMaximumVideoAccessUnitBytes = ready.request.maximumVideoAccessUnitBytes
            activeVideoPipelineBytes = maximumPipelineBytes
            maximumAcceptedVideoAccessUnitBytes.set(
                ready.request.maximumVideoAccessUnitBytes.toLong(),
            )
            maximumPendingOwnedVideoBytes.set(maximumPipelineBytes.toLong())
            maximumPendingOwnedAudioBytes.set(
                if (config.audio == null) {
                    0L
                } else {
                    OpusAudioReceiveLimits.PIPELINE_BYTES.toLong()
                },
            )
            maximumDeferredVideoBytes = maximumPipelineBytes
            if (!transport.installInitialMediaReceiveGeneration(config)) {
                activeMaximumVideoAccessUnitBytes = 0
                activeVideoPipelineBytes = 0
                maximumAcceptedVideoAccessUnitBytes.set(0)
                maximumPendingOwnedVideoBytes.set(0)
                maximumPendingOwnedAudioBytes.set(0)
                maximumDeferredVideoBytes = 0
                return false
            }
            configuredSessionReadyRequest = ready.request
            return true
        }

        /**
         * Install one dormant successor generation before replacement commit submission.
         *
         * @param commit Exact commit response owner and successor selection.
         * @return Whether native atomically retained the prepared generation.
         */
        private fun configurePreparedMediaReceiversLocked(commit: PendingResponse.CommitReplacement): Boolean {
            val prepared = preparedReplacement ?: return false
            if (preparedMediaReceiveGenerationInstalled) {
                return prepared.response === commit.preparation &&
                    preparedSessionReadyRequest?.hasSameWireSelection(commit.request) == true
            }
            if (replacementState != ReplacementState.COMMIT_PENDING ||
                prepared.response !== commit.preparation ||
                acceptedStartSession !== commit.predecessor ||
                preparedSessionReadyRequest?.hasSameWireSelection(commit.request) != true ||
                !commit.request.matches(commit.preparation.successor) ||
                !commit.preparation.successor.video.codec.supportsDirectDisplayProfile(commit.preparation.successor.video.profile)
            ) {
                return false
            }
            val config =
                createMediaReceiveGenerationConfig(
                    commit.preparation.successor,
                    commit.request,
                )
            val successorPipelineBytes =
                VideoReceiveLimits.requiredPipelineBytes(
                    commit.request.maximumVideoAccessUnitBytes,
                )
            preparedVideoPipelineBytes = successorPipelineBytes
            maximumAcceptedVideoAccessUnitBytes.set(
                maxOf(
                    activeMaximumVideoAccessUnitBytes,
                    commit.request.maximumVideoAccessUnitBytes,
                ).toLong(),
            )
            maximumPendingOwnedVideoBytes.set(
                activeVideoPipelineBytes.toLong() + successorPipelineBytes.toLong(),
            )
            maximumPendingOwnedAudioBytes.set(
                if (config.audio == null) {
                    0L
                } else {
                    OpusAudioReceiveLimits.PIPELINE_BYTES.toLong() * 2L
                },
            )
            maximumDeferredVideoBytes = successorPipelineBytes
            if (!transport.prepareMediaReceiveGeneration(config)) {
                preparedVideoPipelineBytes = 0
                restoreActiveMediaBudgetsLocked()
                return false
            }
            preparedMediaReceiveGenerationInstalled = true
            return true
        }

        /**
         * Build one exact atomic Video and optional Audio receive-generation configuration.
         *
         * @param proposal Host-accepted H.264 proposal for this generation.
         * @param ready Client-selected packet and complete-access-unit limits.
         * @return Immutable generation configuration for the native boundary.
         */
        private fun createMediaReceiveGenerationConfig(
            proposal: StartSessionResponse,
            ready: SessionReadyRequest,
        ): MediaReceiveGenerationConfig {
            require(proposal.video.codec.supportsDirectDisplayProfile(proposal.video.profile) && ready.matches(proposal)) {
                "Media receive generation requires its exact accepted video proposal"
            }
            require(
                proposal.video.maximumFecPercentage == 0 ||
                    isCapabilityNegotiated(StreamingAdmissionResponse.CAPABILITY_VIDEO_RS_FEC),
            ) { "Video parity requested without negotiated receiver support" }
            val videoConfig =
                VideoReceiveConfig(
                    sessionWireId = ready.sessionWireId,
                    mediaEpoch = ready.mediaEpoch,
                    completeDatagram = ready.completeDatagram,
                    videoShard = ready.videoShard,
                    codecConfigurationGeneration =
                        proposal.video.codecConfigurationGeneration,
                    maximumVideoAccessUnitBytes = ready.maximumVideoAccessUnitBytes,
                    maximumFecPercentage = proposal.video.maximumFecPercentage,
                )
            val audioConfig =
                if (
                    isCapabilityNegotiated(
                        StreamingAdmissionResponse.CAPABILITY_AUDIO_DATAGRAM,
                    )
                ) {
                    OpusAudioReceiveConfig(
                        ready.sessionWireId,
                        ready.completeDatagram,
                    )
                } else {
                    null
                }
            return MediaReceiveGenerationConfig(videoConfig, audioConfig)
        }

        /**
         * Release and overwrite one exact pending write.
         *
         * @param tag Transport completion tag.
         * @param discardResponse Whether an unanswered request loses correlation ownership.
         * @return Removed write, or `null` for an unknown or already-completed tag.
         */
        private fun discardOutboundLocked(
            tag: Long,
            discardResponse: Boolean = true,
        ): PendingOutboundSend? {
            val pending = outboundSends.remove(tag) ?: return null
            if (discardResponse && pending.expectedResponse != null) {
                val correlationId = requireNotNull(pending.correlationId)
                if (pendingResponses[correlationId] === pending.expectedResponse) {
                    pendingResponses.remove(correlationId)
                }
            }
            pendingOutboundBytes -= pending.bytes.size
            check(pendingOutboundBytes >= 0) {
                "Streaming outbound byte budget underflow"
            }
            Arrays.fill(pending.bytes, 0.toByte())
            return pending
        }

        /**
         * Overwrite every queued or native-accepted Control write at a terminal fence.
         */
        private fun clearOutboundLocked() {
            controlCheck?.cancel(false)
            controlCheck = null
            for (pending in outboundSends.values) {
                Arrays.fill(pending.bytes, 0.toByte())
            }
            outboundSends.clear()
            pendingResponses.clear()
            for (token in pendingHostPings.values) {
                Arrays.fill(token, 0.toByte())
            }
            pendingHostPings.clear()
            pendingOutboundBytes = 0
            outboundApiReady = false
            negotiatedMaximumControlPayload = 0
            clearDeferredAudioLocked()
            clearDeferredVideoLocked()
            cancelReplacementDeadlineLocked()
            preparedReplacement = null
            preparedSessionReadyRequest = null
            preparedMediaReceiveGenerationInstalled = false
            preparedVideoRecoveryRequired = false
            replacementState = ReplacementState.IDLE
            cursorStates.clear()
            retiredSessionWireIds.clear()
            configuredSessionReadyRequest = null
            activeMaximumVideoAccessUnitBytes = 0
            activeVideoPipelineBytes = 0
            preparedVideoPipelineBytes = 0
            maximumAcceptedVideoAccessUnitBytes.set(0)
            maximumPendingOwnedVideoBytes.set(0)
            maximumPendingOwnedAudioBytes.set(0)
            maximumDeferredVideoBytes = 0
            acceptedStartSession = null
            heldPointerButtons.clear()
            commitButtonChanges.clear()
            directSessionState = DirectSessionState.IDLE
            directInputSenderReady = false
            nextInputSequence = FIRST_INPUT_SEQUENCE
            videoRecoveryState = VideoRecoveryState.IDLE
            videoRecoveryCorrelationId = null
            videoRecoveryReissueRequested = false
        }

        private fun handleSendComplete(event: OwnedTransportEvent.SendComplete) {
            if (event.tag == PROOF_SEND_TAG) {
                if (event.status == QuicNativeStatus.CANCELLED && !proofSendCompleted &&
                    (state == State.AWAITING_RESPONSE || state == State.READY)
                ) return
                if (event.status != QuicNativeStatus.SUCCESS ||
                    proofSendCompleted ||
                    (state != State.AWAITING_RESPONSE && state != State.READY)
                ) {
                    fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
                    return
                }
                proofSendCompleted = true
                return
            }

            val pending =
                synchronized(terminalPublicationLock) {
                    discardOutboundLocked(
                        event.tag,
                        discardResponse = event.status != QuicNativeStatus.SUCCESS,
                    )
                }
            // Destroying the native worker cancels its retained writes before it emits
            // Closed. Preserve that event's transport, identity or peer close reason.
            if (pending != null && event.status == QuicNativeStatus.CANCELLED) return
            if (pending == null ||
                event.status != QuicNativeStatus.SUCCESS ||
                state != State.READY
            ) {
                fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
                return
            }
            if (pending.fin) {
                if (!localFinSubmitted || localFinCompleted) {
                    fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
                    return
                }
                localFinCompleted = true
            }
        }

        /**
         * Accept native closure as graceful only after both stream directions completed normally.
         *
         * @param event Exact terminal native status and application code.
         */
        private fun handleNativeClosed(event: OwnedTransportEvent.Closed) {
            val disposition =
                synchronized(terminalPublicationLock) {
                    if (terminalClaim != TerminalClaim.NONE) {
                        NativeCloseDisposition.IGNORE
                    } else {
                        val completeOutboundShutdown =
                            localFinSubmitted &&
                                localFinCompleted &&
                                outboundSends.isEmpty() &&
                                pendingOutboundBytes == 0
                        if (state == State.READY &&
                            completeOutboundShutdown &&
                            controlFinReceived &&
                            event.status == QuicNativeStatus.SUCCESS &&
                            event.appCode == NORMAL_CLOSE_CODE
                        ) {
                            check(
                                claimTerminalLocked(
                                    TerminalClaim.GRACEFUL_CLOSED,
                                    State.CLOSED,
                                ),
                            )
                            NativeCloseDisposition.GRACEFUL_CLOSED
                        } else {
                            check(
                                claimTerminalLocked(
                                    TerminalClaim.FAILED,
                                    State.FAILED,
                                ),
                            )
                            NativeCloseDisposition.FAILED
                        }
                    }
                }
            when (disposition) {
                NativeCloseDisposition.IGNORE -> {
                    Unit
                }

                NativeCloseDisposition.GRACEFUL_CLOSED -> {
                    finishGracefulClose()
                }

                NativeCloseDisposition.FAILED -> {
                    finishClaimedFailure(
                        when {
                            event.status == QuicNativeStatus.HOST_IDENTITY_MISMATCH ->
                                StreamingConnectionFailure.HANDSHAKE_FAILED
                            event.status == QuicNativeStatus.PROTOCOL_FAILURE ||
                                (event.status == QuicNativeStatus.SUCCESS && event.appCode == PROTOCOL_VIOLATION_CODE) ->
                                StreamingConnectionFailure.PROTOCOL_FAILED
                            event.status == QuicNativeStatus.SUCCESS &&
                                (event.appCode == AUTHENTICATION_FAILURE_CODE || event.appCode == AUTHORIZATION_REVOKED_CODE) ->
                                StreamingConnectionFailure.CLIENT_PROOF_FAILED
                            else -> StreamingConnectionFailure.TRANSPORT_CLOSED
                        },
                        IllegalStateException(
                            "Native transport closed with status ${event.status}, " +
                                "code ${event.appCode}",
                        ),
                    )
                }
            }
        }

        /**
         * Finish one already-claimed normal bidirectional Control shutdown.
         */
        private fun finishGracefulClose() {
            var terminalFailure = cleanupAdmission()
            try {
                closeTransportOnce(NORMAL_CLOSE_CODE)
            } catch (closeFailure: Throwable) {
                if (isFatal(closeFailure)) {
                    terminalFailure = appendFailure(terminalFailure, closeFailure)
                }
            }
            try {
                if (terminalFailure == null) {
                    publishClaimedTerminal(
                        TerminalClaim.GRACEFUL_CLOSED,
                        StreamingConnectionEvent.Closed(
                            transport.generation,
                        ),
                    )
                }
            } finally {
                executor.shutdown()
            }
            terminalFailure?.let { throw it }
        }

        private fun completionFailure(completion: ClientProofCompletion): Throwable =
            when (completion) {
                is ClientProofCompletion.SigningFailed -> {
                    completion.cause
                }

                is ClientProofCompletion.TimedOut -> {
                    IllegalStateException("Client Proof timed out")
                }

                is ClientProofCompletion.Cancelled -> {
                    IllegalStateException("Client Proof was cancelled")
                }

                is ClientProofCompletion.Rejected -> {
                    IllegalStateException("Client Proof was rejected: ${completion.reason}")
                }

                is ClientProofCompletion.Success -> {
                    IllegalStateException("Unexpected successful proof disposition")
                }
            }

        private fun fail(
            reason: StreamingConnectionFailure,
            cause: Throwable?,
        ) {
            val claimed =
                synchronized(terminalPublicationLock) {
                    claimTerminalLocked(
                        TerminalClaim.FAILED,
                        State.FAILED,
                    )
                }
            if (!claimed) {
                return
            }
            finishClaimedFailure(reason, cause)
        }

        /**
         * Finish cleanup and publication for one failure already claimed under the lifecycle lock.
         *
         * @param reason Stable actor failure.
         * @param cause Optional local diagnostic.
         */
        private fun finishClaimedFailure(
            reason: StreamingConnectionFailure,
            cause: Throwable?,
        ) {
            var cleanupFatal = cleanupAdmission()
            try {
                closeTransportOnce(applicationCloseCode(reason))
            } catch (closeFailure: Throwable) {
                if (isFatal(closeFailure)) {
                    cleanupFatal = appendFailure(cleanupFatal, closeFailure)
                }
            }
            try {
                if (cleanupFatal == null) {
                    publishClaimedTerminal(
                        TerminalClaim.FAILED,
                        StreamingConnectionEvent.Failed(
                            transport.generation,
                            reason,
                            cause,
                        ),
                    )
                }
            } finally {
                executor.shutdown()
            }
            cleanupFatal?.let { throw it }
        }

        private fun closeOnActor() {
            val claimed =
                synchronized(terminalPublicationLock) {
                    if (terminalClaim != TerminalClaim.CALLER_CLOSE ||
                        state == State.CLOSED
                    ) {
                        false
                    } else {
                        outboundApiReady = false
                        state = State.CLOSED
                        true
                    }
                }
            if (!claimed) {
                executor.shutdown()
                return
            }
            var terminalFailure = cleanupAdmission()
            stopMicrophone()
            try {
                closeTransportOnce(requestedCloseCode.get())
            } catch (closeFailure: Throwable) {
                terminalFailure = appendFailure(terminalFailure, closeFailure)
            } finally {
                executor.shutdown()
            }
            terminalFailure?.let { throw it }
        }

        /**
         * Best-effort terminal cleanup for every actor-owned timer, proof, and byte buffer.
         *
         * <p>Non-fatal cancellation failures are contained because no extension point may prevent
         * native close or secret clearing. Fatal VM failures are retained until every cleanup action
         * has run and the caller has closed the transport.
         *
         * @return First fatal failure, with any later fatal failures suppressed.
         */
        private fun cleanupAdmission(): Throwable? {
            var fatalFailure: Throwable? = null
            val connectionDeadline = connectionTimeout
            connectionTimeout = null
            try {
                connectionDeadline?.cancel(false)
            } catch (failure: Throwable) {
                if (isFatal(failure)) {
                    fatalFailure = appendFailure(fatalFailure, failure)
                }
            }
            val admissionDeadline = admissionTimeout
            admissionTimeout = null
            try {
                admissionDeadline?.cancel(false)
            } catch (failure: Throwable) {
                if (isFatal(failure)) {
                    fatalFailure = appendFailure(fatalFailure, failure)
                }
            }
            val cancellation = proofCancellation
            proofCancellation = null
            try {
                cancellation?.cancel()
            } catch (failure: Throwable) {
                if (isFatal(failure)) {
                    fatalFailure = appendFailure(fatalFailure, failure)
                }
            }
            try {
                proofScheduler.cancelGeneration(transport.generation)
            } catch (failure: Throwable) {
                if (isFatal(failure)) {
                    fatalFailure = appendFailure(fatalFailure, failure)
                }
            }
            val request = admission
            admission = null
            try {
                request?.close()
            } catch (failure: Throwable) {
                if (isFatal(failure)) {
                    fatalFailure = appendFailure(fatalFailure, failure)
                }
            }
            Arrays.fill(responseBytes, 0.toByte())
            Arrays.fill(earlyHelloResponseBytes, 0.toByte())
            pendingResumptionTicket?.let { Arrays.fill(it, 0.toByte()) }
            pendingResumptionTicket = null
            Arrays.fill(softwareVersion, 0.toByte())
            controlAssembler?.clear()
            controlAssembler = null
            admittedHostCapabilities = null
            synchronized(terminalPublicationLock) {
                clearOutboundLocked()
            }
            clearPendingAudioTransfers()
            return fatalFailure
        }

        /**
         * Fail-close when the bounded actor cannot accept a terminal command.
         *
         * <p>This fallback does not mutate admission buffers that may be in use on the actor thread.
         * Outbound buffers are separately protected by [terminalPublicationLock], so they can be
         * cancelled and overwritten immediately. When rejection means the queue is full, its next
         * serialized command observes [closeRequested] and performs the remaining [cleanupAdmission];
         * when rejection means the executor is terminal, cleanup already ran. Non-fatal cleanup
         * failures are contained so native release and executor shutdown still run.
         */
        private fun cancelOutsideActor() {
            val ownsFallback =
                synchronized(terminalPublicationLock) {
                    when (terminalClaim) {
                        TerminalClaim.NONE -> {
                            terminalClaim = TerminalClaim.CALLER_CLOSE
                            closeRequested.set(true)
                            outboundApiReady = false
                            clearOutboundLocked()
                            true
                        }

                        TerminalClaim.CALLER_CLOSE -> {
                            closeRequested.set(true)
                            outboundApiReady = false
                            clearOutboundLocked()
                            true
                        }

                        TerminalClaim.FAILED,
                        TerminalClaim.GRACEFUL_CLOSED,
                        -> {
                            false
                        }
                    }
                }
            if (!ownsFallback) {
                return
            }
            clearPendingAudioTransfers()
            var fatalFailure: Throwable? = null
            try {
                proofScheduler.cancelGeneration(transport.generation)
            } catch (failure: Throwable) {
                if (isFatal(failure)) {
                    fatalFailure = failure
                }
            }
            try {
                closeTransportOnce(requestedCloseCode.get())
            } catch (failure: Throwable) {
                if (isFatal(failure)) {
                    fatalFailure = appendFailure(fatalFailure, failure)
                }
            } finally {
                executor.shutdown()
            }
            fatalFailure?.let { throw it }
        }

        /**
         * Publish one actor event only if caller close has not linearized first.
         *
         * <p>The listener runs while holding the reentrant publication lock. Therefore an external
         * [close] either wins before this check or waits until the already-won publication completes.
         *
         * @param event State or control-data event owned by this actor.
         * @return Whether the listener received the event.
         */
        private fun publishIfOpen(event: StreamingConnectionEvent): Boolean =
            synchronized(terminalPublicationLock) {
                if (terminalClaim != TerminalClaim.NONE || closeRequested.get()) {
                    false
                } else {
                    if (event is StreamingConnectionEvent.Ready) {
                        negotiatedMaximumControlPayload =
                            event.response.maximumControlPayload
                        controlAssembler =
                            StreamingControlFrameAssembler(
                                STREAMING_RESPONSE_BYTES.toLong(),
                                negotiatedMaximumControlPayload,
                            )
                        outboundApiReady = true
                    }
                    listener.onEvent(event)
                    true
                }
            }

        /**
         * Atomically claim one actor-owned terminal state and fence every public outbound API.
         *
         * @param claim Failure or graceful-close claim.
         * @param terminalState Matching actor terminal state.
         * @return Whether no caller or actor terminal path had already won.
         */
        private fun claimTerminalLocked(
            claim: TerminalClaim,
            terminalState: State,
        ): Boolean {
            require(
                (claim == TerminalClaim.FAILED && terminalState == State.FAILED) ||
                    (claim == TerminalClaim.GRACEFUL_CLOSED && terminalState == State.CLOSED),
            ) {
                "Actor terminal claim and state do not match"
            }
            if (terminalClaim != TerminalClaim.NONE) {
                return false
            }
            terminalClaim = claim
            outboundApiReady = false
            state = terminalState
            return true
        }

        /**
         * Publish the terminal event owned by an already-won actor terminal claim.
         *
         * <p>Later caller close cannot suppress this event because it cannot replace [terminalClaim].
         *
         * @param claim Exact actor terminal winner.
         * @param event Matching failure or graceful-close event.
         * @return Whether the claim still owned terminal publication.
         */
        private fun publishClaimedTerminal(
            claim: TerminalClaim,
            event: StreamingConnectionEvent,
        ): Boolean =
            synchronized(terminalPublicationLock) {
                if (terminalClaim != claim) {
                    false
                } else {
                    listener.onEvent(event)
                    true
                }
            }

        /**
         * Claim and close the actor's sole transport owner exactly once across actor and fallback paths.
         *
         * @param appCode Protocol-v1 application close code.
         */
        private fun closeTransportOnce(appCode: Long) {
            transportRef.getAndSet(null)?.close(appCode)
        }

        /**
         * Determine whether a failure must be rethrown after best-effort terminal cleanup.
         *
         * @param failure Failure raised by a cleanup extension point.
         * @return Whether the VM requires propagation.
         */
        private fun isFatal(failure: Throwable): Boolean = failure is VirtualMachineError || failure is ThreadDeath

        /**
         * Retain one failure and attach any later failure without losing either diagnostic.
         *
         * @param current Failure already retained, if any.
         * @param additional Newly observed failure.
         * @return The retained primary failure.
         */
        private fun appendFailure(
            current: Throwable?,
            additional: Throwable,
        ): Throwable {
            if (current == null) {
                return additional
            }
            if (current === additional) {
                return current
            }
            try {
                current.addSuppressed(additional)
            } catch (_: Throwable) {
                // Failure aggregation must never interrupt terminal cleanup.
            }
            return current
        }

        /**
         * Map one terminal actor failure to the exact protocol-v1 section 11 application code.
         *
         * @param reason Stable local failure category.
         * @return Protocol-v1 application close code.
         */
        private fun applicationCloseCode(reason: StreamingConnectionFailure): Long =
            when (reason) {
                StreamingConnectionFailure.CLIENT_PROOF_FAILED -> AUTHENTICATION_FAILURE_CODE

                StreamingConnectionFailure.PROTOCOL_FAILED,
                StreamingConnectionFailure.HANDSHAKE_FAILED,
                -> PROTOCOL_VIOLATION_CODE

                StreamingConnectionFailure.CONNECTION_TIMED_OUT,
                StreamingConnectionFailure.ADMISSION_TIMED_OUT,
                StreamingConnectionFailure.CONTROL_TIMED_OUT,
                -> IDLE_TIMEOUT_CODE

                StreamingConnectionFailure.CALLBACK_MAILBOX_OVERFLOW,
                StreamingConnectionFailure.MEDIA_PIPELINE_OVERFLOW,
                -> RESOURCE_LIMIT_CODE

                StreamingConnectionFailure.START_FAILED,
                StreamingConnectionFailure.TRANSPORT_CLOSED,
                -> NORMAL_CLOSE_CODE
            }

        /**
         * Submit one deadline decision to the actor or fail-close if its bounded queue is unavailable.
         *
         * @param command Deadline decision owned by the actor.
         */
        private fun submitDeadline(command: () -> Unit) {
            if (!submitActor(command)) {
                cancelOutsideActor()
            }
        }

        private fun submitActor(command: Runnable): Boolean =
            try {
                executor.execute(command)
                true
            } catch (_: RejectedExecutionException) {
                false
            }

        /**
         * Advance the shared nonzero unsigned 32-bit input serial.
         *
         * @param current Current value in the inclusive range 1 through 0xffffffff.
         * @return Next value with zero skipped after wrap.
         */
        private fun incrementInputSequence(current: Long): Long =
            if (current == MAX_INPUT_SEQUENCE) {
                FIRST_INPUT_SEQUENCE
            } else {
                current + 1L
            }

        private companion object {
            const val DEFAULT_ACTOR_QUEUE_CAPACITY = 32
            const val MAX_ACTOR_QUEUE_CAPACITY = 256
            const val DEFAULT_CONNECTION_TIMEOUT_MILLIS = 10_000L
            const val MAX_CONNECTION_TIMEOUT_MILLIS = 60_000L
            const val DEFAULT_ADMISSION_TIMEOUT_MILLIS = 2_000L
            const val MAX_ADMISSION_TIMEOUT_MILLIS = 10_000L
            const val STREAMING_RESPONSE_BYTES = 122
            const val RESPONSE_ENVELOPE_BYTES = 24
            const val CLIENT_PROOF_RESPONSE_BYTES = RESPONSE_ENVELOPE_BYTES
            const val EARLY_HELLO_RESPONSE_BYTES =
                STREAMING_RESPONSE_BYTES - CLIENT_PROOF_RESPONSE_BYTES
            const val PROOF_SEND_TAG = 1L
            const val FIRST_CONTROL_SEND_TAG = 2L
            const val FIRST_CONTROL_CORRELATION_ID = 3L
            const val FIRST_INPUT_SEQUENCE = 1L
            const val MAX_INPUT_SEQUENCE = 0xffff_ffffL
            const val AUDIO_PCM_BLOCK_BYTES =
                OpusAudioReceiveLimits.PCM_VALUES_PER_BLOCK * Short.SIZE_BYTES
            const val EXHAUSTED_CONTROL_CORRELATION_ID = 0L
            const val MAX_PENDING_OUTBOUND_SENDS = 8
            const val MAX_PENDING_RESPONSES = 8
            const val MAX_PENDING_HOST_PINGS = 8
            const val MAX_PENDING_OUTBOUND_BYTES = 256 * 1024
            const val MAXIMUM_DEFERRED_VIDEO_EVENTS = 4
            const val MAXIMUM_RETIRED_SESSION_WIRE_IDS = 4
            const val CONTROL_MESSAGE_ENVELOPE_BYTES = 24
            const val CONTROL_TLV_HEADER_BYTES = 8
            const val PING_TOKEN_FIELD_ID = 1
            const val MAXIMUM_PING_TOKEN_BYTES = 32
            const val MAXIMUM_PROTOCOL_CONTROL_PAYLOAD_BYTES = 65_536
            const val NORMAL_CLOSE_CODE = 0x1000L
            const val PROTOCOL_VIOLATION_CODE = 0x1001L
            const val AUTHENTICATION_FAILURE_CODE = 0x1002L
            const val AUTHORIZATION_REVOKED_CODE = 0x1003L
            val CONTROL_PROBE_INTERVAL_NANOS = TimeUnit.SECONDS.toNanos(8)
            val CONTROL_RESPONSE_TIMEOUT_NANOS = TimeUnit.SECONDS.toNanos(30)
            const val RESOURCE_LIMIT_CODE = 0x1004L
            const val IDLE_TIMEOUT_CODE = 0x1005L

            val deadlineScheduler: ScheduledExecutorService =
                Executors.newSingleThreadScheduledExecutor {
                    Thread(it, "quic-admission-deadlines").apply {
                        isDaemon = true
                    }
                }

            val unavailableAuthorizationUpdater =
                ObservedAuthorizationUpdater { _, _, _, _ ->
                    throw IllegalStateException(
                        "Durable authorization updater is unavailable",
                    )
                }
        }

        private class ActorThreadFactory : ThreadFactory {
            override fun newThread(runnable: Runnable): Thread =
                Thread(runnable, "quic-streaming-actor").apply {
                    isDaemon = true
                }
        }
    }
