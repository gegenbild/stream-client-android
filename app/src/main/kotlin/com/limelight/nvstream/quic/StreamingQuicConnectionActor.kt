package com.limelight.nvstream.quic

import com.limelight.nvstream.jni.ProtocolV1Bridge
import com.limelight.nvstream.quic.transport.NativeQuicTransport
import com.limelight.nvstream.quic.transport.QuicNativeStatus
import com.limelight.nvstream.quic.transport.QuicTransport
import com.limelight.nvstream.quic.transport.QuicTransportConfig
import com.limelight.nvstream.quic.transport.QuicTransportEvent
import com.limelight.nvstream.quic.transport.QuicTransportListener
import com.limelight.nvstream.quic.transport.QuicTransportProfile
import java.io.Closeable
import java.security.MessageDigest
import java.util.Arrays
import java.util.concurrent.ArrayBlockingQueue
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

/**
 * Shared-codec boundary used by a Streaming connection actor.
 */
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
     * Decode the exact successful proof and CLIENT_HELLO response sequence.
     *
     * @param responseBytes Exact preface-free reverse stream bytes.
     * @return Validated admission response.
     */
    fun decodeResponse(responseBytes: ByteArray): StreamingAdmissionResponse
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

    override fun decodeResponse(responseBytes: ByteArray): StreamingAdmissionResponse =
        ProtocolV1Bridge.decodeStreamingAdmissionResponse(responseBytes)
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

    /** The native transport closed before admission completed. */
    TRANSPORT_CLOSED,

    /** The bounded application callback mailbox could not retain another event. */
    CALLBACK_MAILBOX_OVERFLOW,
}

/**
 * Published state or promoted control-stream data from a Streaming actor.
 */
sealed class StreamingConnectionEvent {
    /**
     * The transport is authenticated, admitted, and promoted.
     *
     * @property generation Process-local transport generation.
     * @property response Validated Host capability and limit snapshot.
     */
    class Ready(
        val generation: Long,
        val response: StreamingAdmissionResponse,
    ) : StreamingConnectionEvent()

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
     * @param event Ready state, ordered control data, or terminal failure.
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
 * published as [StreamingConnectionEvent.ControlData] in absolute-offset order.
 *
 * @param host Host route selected by discovery or user configuration.
 * @param port Host QUIC UDP port.
 * @param binding Durable cryptographic Host binding.
 * @param capabilityBits Defined Client capability bits.
 * @param softwareVersionUtf8 Canonical UTF-8 Artemis version bytes.
 * @param proofScheduler Process-wide bounded Keystore scheduler.
 * @param listener Ready, ordered control-data, or failure listener.
 * @param transportFactory Instance transport factory.
 * @param admissionCodec Shared protocol codec.
 * @param actorQueueCapacity Maximum queued actor tasks.
 * @param connectionTimeoutMillis Deadline from start until a TLS handshake event is accepted.
 * @param admissionTimeoutMillis Deadline after TLS completion.
 */
class StreamingQuicConnectionActor @JvmOverloads constructor(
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
    actorQueueCapacity: Int = DEFAULT_ACTOR_QUEUE_CAPACITY,
    private val connectionTimeoutMillis: Long = DEFAULT_CONNECTION_TIMEOUT_MILLIS,
    private val admissionTimeoutMillis: Long = DEFAULT_ADMISSION_TIMEOUT_MILLIS,
    threadFactory: ThreadFactory = ActorThreadFactory(),
    private val scheduler: ScheduledExecutorService = deadlineScheduler,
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

    private sealed class OwnedTransportEvent {
        class Handshake(
            val exporter: ByteArray,
            val peerSpki: ByteArray,
        ) : OwnedTransportEvent()

        class Data(
            val offset: Long,
            val bytes: ByteArray,
            val fin: Boolean,
            val early: Boolean,
        ) : OwnedTransportEvent()

        class SendComplete(
            val tag: Long,
            val status: Int,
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
                is Data -> Arrays.fill(bytes, 0.toByte())
                is SendComplete,
                is Closed,
                -> Unit
            }
        }
    }

    private val softwareVersion = softwareVersionUtf8.clone()
    private val executor: ThreadPoolExecutor
    private val transportRef = AtomicReference<QuicTransport?>()
    private val startRequested = AtomicBoolean(false)
    private val closeRequested = AtomicBoolean(false)
    private val requestedCloseCode = AtomicLong(NORMAL_CLOSE_CODE)
    private val terminalPublicationLock = Any()
    private val transport: QuicTransport
    private var state = State.NEW
    @Volatile
    private var admission: StreamingAdmissionRequest? = null
    private var proofCancellation: StreamingProofCancellation? = null
    private var connectionTimeout: ScheduledFuture<*>? = null
    private var admissionTimeout: ScheduledFuture<*>? = null
    private val responseBytes = ByteArray(STREAMING_RESPONSE_BYTES)
    private var responseSize = 0
    private var nextControlOffset = STREAMING_RESPONSE_BYTES.toLong()
    private var controlFinReceived = false
    private var proofSendCompleted = false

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
                ArrayBlockingQueue(actorQueueCapacity),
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
                if (closeRequested.get()) {
                    false
                } else {
                    requestedCloseCode.set(appCode)
                    closeRequested.set(true)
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
            val startAccepted = transport.start(config)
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
        }
    }

    private fun transferTransportEvent(event: QuicTransportEvent) {
        if (event.generation != transport.generation || closeRequested.get()) {
            return
        }
        val owned =
            when (event) {
                is QuicTransportEvent.HandshakeComplete ->
                    OwnedTransportEvent.Handshake(
                        event.copyExporter(),
                        event.copyPeerSpkiSha256(),
                    )
                is QuicTransportEvent.Stream0Data ->
                    OwnedTransportEvent.Data(
                        event.offset,
                        event.copyData(),
                        event.fin,
                        event.earlyData,
                    )
                is QuicTransportEvent.Stream0SendComplete ->
                    OwnedTransportEvent.SendComplete(event.tag, event.status)
                is QuicTransportEvent.Closed ->
                    OwnedTransportEvent.Closed(event.status, event.appCode)
            }
        if (!submitActor {
                try {
                    if (closeRequested.get()) {
                        closeOnActor()
                    } else {
                        handleTransportEvent(owned)
                    }
                } finally {
                    owned.clear()
                }
            }) {
            owned.clear()
            cancelOutsideActor()
        }
    }

    private fun handleTransportEvent(event: OwnedTransportEvent) {
        when (event) {
            is OwnedTransportEvent.Handshake -> handleHandshake(event)
            is OwnedTransportEvent.Data -> handleData(event)
            is OwnedTransportEvent.SendComplete -> handleSendComplete(event)
            is OwnedTransportEvent.Closed -> {
                if (state != State.FAILED && state != State.CLOSED) {
                    fail(
                        StreamingConnectionFailure.TRANSPORT_CLOSED,
                        IllegalStateException(
                            "Native transport closed with status ${event.status}, code ${event.appCode}",
                        ),
                    )
                }
            }
        }
    }

    private fun handleHandshake(event: OwnedTransportEvent.Handshake) {
        if (state != State.CONNECTING ||
            !MessageDigest.isEqual(binding.hostIdentity, event.peerSpki)
        ) {
            fail(StreamingConnectionFailure.HANDSHAKE_FAILED, null)
            return
        }
        val request = admission ?: run {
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
                admissionCodec.assembleProofFirst(
                    binding.credentialScheme,
                    payload,
                    requestBytes,
                )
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

        when (state) {
            State.AWAITING_RESPONSE -> handleAdmissionData(event)
            State.READY -> publishControlData(event.offset, event.bytes, 0, event.fin)
            else -> fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
        }
    }

    /**
     * Consume only the remaining admission prefix and hand any same-callback suffix to READY.
     *
     * @param event Contiguous non-early stream-zero data at the exact expected response offset.
     */
    private fun handleAdmissionData(event: OwnedTransportEvent.Data) {
        if (event.offset != responseSize.toLong()) {
            fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
            return
        }
        val responseRemaining = responseBytes.size - responseSize
        val responseByteCount = minOf(event.bytes.size, responseRemaining)
        if (event.fin && responseByteCount < responseRemaining) {
            fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
            return
        }
        System.arraycopy(event.bytes, 0, responseBytes, responseSize, responseByteCount)
        responseSize += responseByteCount
        if (responseSize != responseBytes.size) {
            return
        }
        if (!completeAdmission()) {
            return
        }

        val suffixOffset = event.offset + responseByteCount
        val hasSuffix = responseByteCount != event.bytes.size
        if (hasSuffix || event.fin) {
            publishControlData(
                suffixOffset,
                event.bytes,
                responseByteCount,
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
            state = State.READY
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

        val promotedData = bytes.copyOfRange(startIndex, bytes.size)
        try {
            nextControlOffset += dataSize
            controlFinReceived = fin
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
            Arrays.fill(promotedData, 0.toByte())
        }
    }

    private fun handleSendComplete(event: OwnedTransportEvent.SendComplete) {
        if (event.tag != PROOF_SEND_TAG ||
            event.status != QuicNativeStatus.SUCCESS ||
            proofSendCompleted ||
            (state != State.AWAITING_RESPONSE && state != State.READY)
        ) {
            fail(StreamingConnectionFailure.PROTOCOL_FAILED, null)
            return
        }
        proofSendCompleted = true
    }

    private fun completionFailure(completion: ClientProofCompletion): Throwable =
        when (completion) {
            is ClientProofCompletion.SigningFailed -> completion.cause
            is ClientProofCompletion.TimedOut ->
                IllegalStateException("Client Proof timed out")
            is ClientProofCompletion.Cancelled ->
                IllegalStateException("Client Proof was cancelled")
            is ClientProofCompletion.Rejected ->
                IllegalStateException("Client Proof was rejected: ${completion.reason}")
            is ClientProofCompletion.Success ->
                IllegalStateException("Unexpected successful proof disposition")
        }

    private fun fail(
        reason: StreamingConnectionFailure,
        cause: Throwable?,
    ) {
        if (state == State.FAILED || state == State.CLOSED) {
            return
        }
        state = State.FAILED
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
                publishIfOpen(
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
        if (state == State.CLOSED || state == State.FAILED) {
            executor.shutdown()
            return
        }
        state = State.CLOSED
        var terminalFailure = cleanupAdmission()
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
        Arrays.fill(softwareVersion, 0.toByte())
        return fatalFailure
    }

    /**
     * Fail-close when the bounded actor cannot accept a terminal command.
     *
     * <p>This fallback deliberately does not mutate actor-owned buffers. When rejection means the
     * queue is full, its next serialized command observes [closeRequested] and performs
     * [cleanupAdmission]; when rejection means the executor is terminal, cleanup already ran.
     * Non-fatal cleanup failures are contained so native release and executor shutdown still run.
     */
    private fun cancelOutsideActor() {
        synchronized(terminalPublicationLock) {
            closeRequested.set(true)
        }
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
            if (closeRequested.get()) {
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
    private fun isFatal(failure: Throwable): Boolean =
        failure is VirtualMachineError || failure is ThreadDeath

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
            -> IDLE_TIMEOUT_CODE
            StreamingConnectionFailure.CALLBACK_MAILBOX_OVERFLOW -> RESOURCE_LIMIT_CODE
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

    private fun submitActor(command: () -> Unit): Boolean =
        try {
            executor.execute(command)
            true
        } catch (_: RejectedExecutionException) {
            false
        }

    private companion object {
        const val DEFAULT_ACTOR_QUEUE_CAPACITY = 32
        const val MAX_ACTOR_QUEUE_CAPACITY = 256
        const val DEFAULT_CONNECTION_TIMEOUT_MILLIS = 10_000L
        const val MAX_CONNECTION_TIMEOUT_MILLIS = 60_000L
        const val DEFAULT_ADMISSION_TIMEOUT_MILLIS = 2_000L
        const val MAX_ADMISSION_TIMEOUT_MILLIS = 10_000L
        const val STREAMING_RESPONSE_BYTES = 122
        const val PROOF_SEND_TAG = 1L
        const val NORMAL_CLOSE_CODE = 0x1000L
        const val PROTOCOL_VIOLATION_CODE = 0x1001L
        const val AUTHENTICATION_FAILURE_CODE = 0x1002L
        const val RESOURCE_LIMIT_CODE = 0x1004L
        const val IDLE_TIMEOUT_CODE = 0x1005L

        val deadlineScheduler: ScheduledExecutorService =
            Executors.newSingleThreadScheduledExecutor {
                Thread(it, "quic-admission-deadlines").apply {
                    isDaemon = true
                }
            }
    }

    private class ActorThreadFactory : ThreadFactory {
        override fun newThread(runnable: Runnable): Thread =
            Thread(runnable, "quic-streaming-actor").apply {
                isDaemon = true
            }
    }
}
