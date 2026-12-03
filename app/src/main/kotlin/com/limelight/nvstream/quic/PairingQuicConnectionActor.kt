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
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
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
import java.util.concurrent.atomic.AtomicReference

/**
 * Cancellation boundary for one asynchronous Pairing Client Proof.
 */
fun interface PairingProofCancellation {
    /**
     * Attempt to cancel the proof request.
     *
     * @return Whether cancellation won its terminal race.
     */
    fun cancel(): Boolean
}

/**
 * Schedules Pairing Client Proof work outside the connection actor.
 */
interface PairingProofScheduler {
    /**
     * Submit one exporter-bound Pairing proof.
     *
     * <p>The invitation may already have destroyed its secret. Only its immutable Host ID and Host
     * Identity may be inspected by an implementation.
     *
     * @param generation Connection generation.
     * @param invitation Validated invitation identity.
     * @param credential Candidate per-Host credential.
     * @param exporter Exact regular TLS exporter.
     * @param admissionHash SHA-256 of the canonical PAIR_REQUEST.
     * @param callbackExecutor Actor executor that owns completion handling.
     * @param callback Terminal proof completion.
     * @return Cancellation boundary.
     */
    fun submit(
        generation: Long,
        invitation: PairingInvitation,
        credential: ClientCredential,
        exporter: ByteArray,
        admissionHash: ByteArray,
        callbackExecutor: Executor,
        callback: ClientProofCallback,
    ): PairingProofCancellation

    /**
     * Cancel all outstanding proof requests stamped with [generation].
     *
     * @param generation Obsolete connection generation.
     * @return Number of requests whose cancellation won.
     */
    fun cancelGeneration(generation: Long): Int
}

/**
 * Adapts the process-wide [ClientProofWorkQueue] to a Pairing actor.
 *
 * @param queue Process-wide bounded Android Keystore worker.
 */
class ClientProofQueuePairingScheduler(
    private val queue: ClientProofWorkQueue,
) : PairingProofScheduler {
    override fun submit(
        generation: Long,
        invitation: PairingInvitation,
        credential: ClientCredential,
        exporter: ByteArray,
        admissionHash: ByteArray,
        callbackExecutor: Executor,
        callback: ClientProofCallback,
    ): PairingProofCancellation {
        val submission =
            queue.submitPairing(
                generation,
                invitation,
                credential,
                exporter,
                admissionHash,
                callbackExecutor,
                callback,
            )
        return PairingProofCancellation { submission.cancel() }
    }

    override fun cancelGeneration(generation: Long): Int = queue.cancelGeneration(generation)
}

/**
 * Coordinates durable Host state and its Android Keystore credential.
 *
 * <p>The production implementation linearizes activation with candidate deletion. This is
 * load-bearing: a cleanup race must never delete an alias after a durable binding references it.
 */
interface PairingSecurityPersistence {
    /**
     * Load a durable binding before any network operation.
     *
     * @param hostId Exact invitation Host ID.
     * @return Existing binding, or `null`.
     */
    fun loadBinding(hostId: ByteArray): HostSecurityBinding?

    /**
     * Validate that an already activated binding still has its exact Keystore credential.
     *
     * @param binding Durable binding.
     */
    fun validateActivatedCredential(binding: HostSecurityBinding)

    /**
     * Create or validate the deterministic candidate credential for a Host tuple.
     *
     * @param hostId Exact invitation Host ID.
     * @param hostIdentity Exact invitation Host Identity.
     * @return Validated candidate credential.
     */
    fun getOrCreateCredential(
        hostId: ByteArray,
        hostIdentity: ByteArray,
    ): ClientCredential

    /**
     * Atomically activate an exact security binding and its selected reconnect endpoint.
     *
     * <p>For an existing exact binding, callers must first authenticate a changed routing cache
     * through pinned Host-identity TLS. Endpoint changes never alter security binding fields.
     *
     * @param binding New Pair response binding or exact existing durable binding.
     * @param endpoint Canonical route and QUIC port used by this Pairing transaction.
     */
    fun activate(
        binding: HostSecurityBinding,
        endpoint: PairedHostEndpoint,
    )

    /**
     * Delete a candidate unless durable state already references its alias.
     *
     * <p>If durable state cannot be read, implementations must fail closed and retain the alias.
     *
     * @param hostId Candidate Host ID.
     * @param credential Candidate credential.
     */
    fun discardUnlessActivated(
        hostId: ByteArray,
        credential: ClientCredential,
    )
}

/**
 * Production pairing persistence backed by [HostSecurityStore] and [ClientCredentialManager].
 *
 * @param store Dedicated fail-closed Host binding store.
 * @param credentialManager Android Keystore credential manager.
 */
class AndroidPairingSecurityPersistence(
    private val store: HostSecurityStore,
    private val credentialManager: ClientCredentialManager,
) : PairingSecurityPersistence {
    override fun loadBinding(hostId: ByteArray): HostSecurityBinding? =
        synchronized(lifecycleLock) {
            store.loadByHostId(hostId)
        }

    override fun validateActivatedCredential(binding: HostSecurityBinding) {
        synchronized(lifecycleLock) {
            credentialManager.load(binding)
        }
    }

    override fun getOrCreateCredential(
        hostId: ByteArray,
        hostIdentity: ByteArray,
    ): ClientCredential =
        synchronized(lifecycleLock) {
            credentialManager.getOrCreate(hostId, hostIdentity)
        }

    override fun activate(
        binding: HostSecurityBinding,
        endpoint: PairedHostEndpoint,
    ) {
        synchronized(lifecycleLock) {
            credentialManager.load(binding)
            store.activatePairing(binding, endpoint)
        }
    }

    override fun discardUnlessActivated(
        hostId: ByteArray,
        credential: ClientCredential,
    ) {
        synchronized(lifecycleLock) {
            val existing = store.loadByHostId(hostId)
            if (existing != null && existing.keyAlias == credential.alias) {
                return
            }
            credentialManager.delete(credential)
        }
    }

    private companion object {
        /**
         * Process-wide transaction boundary spanning the SQLite and Keystore resources.
         */
        val lifecycleLock = Any()
    }
}

/**
 * A process-local lease for one Pairing Host tuple.
 */
fun interface PairingReservation : Closeable {
    /**
     * Release the Host tuple. This operation must be idempotent.
     */
    override fun close()
}

/**
 * Reserves exact `(Host ID, Host Identity)` tuples before Keystore or network work.
 */
interface PairingReservationRegistry {
    /**
     * Try to reserve one Host tuple without waiting.
     *
     * @param hostId Exact 16-byte Host ID.
     * @param hostIdentity Exact 32-byte Host Identity.
     * @return Exclusive lease, or `null` if the tuple is busy or the registry is full.
     */
    fun tryReserve(
        hostId: ByteArray,
        hostIdentity: ByteArray,
    ): PairingReservation?
}

/**
 * Thread-safe bounded Pairing reservation registry.
 *
 * @param maximumActive Maximum number of simultaneous process-local Pairing attempts.
 */
class BoundedPairingReservationRegistry(
    private val maximumActive: Int,
) : PairingReservationRegistry {
    private class HostTuple(
        hostId: ByteArray,
        hostIdentity: ByteArray,
    ) {
        val id = hostId.clone()
        val identity = hostIdentity.clone()
        private val stableHash = 31 * Arrays.hashCode(id) + Arrays.hashCode(identity)

        override fun hashCode(): Int = stableHash

        override fun equals(other: Any?): Boolean =
            other is HostTuple &&
                MessageDigest.isEqual(id, other.id) &&
                MessageDigest.isEqual(identity, other.identity)

        fun clear() {
            Arrays.fill(id, 0.toByte())
            Arrays.fill(identity, 0.toByte())
        }
    }

    private val active = HashSet<HostTuple>()

    init {
        require(maximumActive in 1..MAXIMUM_RESERVATIONS) {
            "maximumActive must be between 1 and $MAXIMUM_RESERVATIONS"
        }
    }

    @Synchronized
    override fun tryReserve(
        hostId: ByteArray,
        hostIdentity: ByteArray,
    ): PairingReservation? {
        ClientProofTranscript.requireLength(hostId, HOST_ID_BYTES, "hostId")
        ClientProofTranscript.requireLength(hostIdentity, HOST_IDENTITY_BYTES, "hostIdentity")
        if (active.size >= maximumActive) {
            return null
        }
        val key = HostTuple(hostId, hostIdentity)
        if (!active.add(key)) {
            key.clear()
            return null
        }
        val released = AtomicBoolean(false)
        return PairingReservation {
            if (released.compareAndSet(false, true)) {
                release(key)
            }
        }
    }

    @Synchronized
    private fun release(key: HostTuple) {
        active.remove(key)
        key.clear()
    }

    private companion object {
        const val HOST_ID_BYTES = 16
        const val HOST_IDENTITY_BYTES = 32
        const val MAXIMUM_RESERVATIONS = 64
    }
}

/**
 * Process-global reservation registry shared by production Pairing actors.
 */
object ProcessPairingReservationRegistry : PairingReservationRegistry {
    private val delegate = BoundedPairingReservationRegistry(8)

    override fun tryReserve(
        hostId: ByteArray,
        hostIdentity: ByteArray,
    ): PairingReservation? = delegate.tryReserve(hostId, hostIdentity)
}

/**
 * Owns canonical PAIR_REQUEST bytes and their exact proof binding.
 */
class PairingAdmissionRequest internal constructor(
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
        ClientProofTranscript.requireLength(hash, SHA256_BYTES, "admissionHash")
    }

    /**
     * Copy the canonical PAIR_REQUEST envelope and payload.
     *
     * @return Independently owned request bytes.
     */
    @Synchronized
    fun copyRequestBytes(): ByteArray {
        check(!closed.get()) {
            "Pairing admission request is closed"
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
            "Pairing admission request is closed"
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

    private companion object {
        const val SHA256_BYTES = 32
    }
}

/**
 * Shared-codec boundary used by a Pairing connection actor.
 */
interface PairingAdmissionCodec {
    /**
     * Build a canonical PAIR_REQUEST and its SHA-256 proof binding.
     *
     * @param invitation Validated, open Pairing invitation.
     * @param clientNameUtf8 Nonempty canonical UTF-8 Client display name.
     * @return Secret-owning prepared request.
     */
    fun prepare(
        invitation: PairingInvitation,
        clientNameUtf8: ByteArray,
    ): PairingAdmissionRequest

    /**
     * Assemble the proof-first Pair Control Lane batch.
     *
     * @param scheme Candidate credential scheme.
     * @param proofPayload Canonical Pairing CLIENT_PROOF payload.
     * @param admissionRequest Canonical PAIR_REQUEST envelope and payload.
     * @return Complete first stream-zero write.
     */
    fun assembleProofFirst(
        scheme: CredentialScheme,
        proofPayload: ByteArray,
        admissionRequest: ByteArray,
    ): ByteArray

    /**
     * Decode the exact successful proof and PAIR_REQUEST response sequence.
     *
     * @param responseBytes Exact 153 preface-free reverse-stream bytes.
     * @return Validated Pairing response.
     */
    fun decodeResponse(responseBytes: ByteArray): PairingAdmissionResponse
}

/**
 * Production Pairing admission codec backed by moonlight-common-c.
 */
class NativePairingAdmissionCodec : PairingAdmissionCodec {
    override fun prepare(
        invitation: PairingInvitation,
        clientNameUtf8: ByteArray,
    ): PairingAdmissionRequest {
        requireCanonicalClientName(clientNameUtf8)
        val hostId = invitation.hostId
        val tokenId = invitation.tokenId
        val secret = invitation.copyInvitationSecret()
        var encoded: ByteArray? = null
        var hash: ByteArray? = null
        try {
            encoded =
                ProtocolV1Bridge.encodePairingAdmission(
                    hostId,
                    tokenId,
                    secret,
                    clientNameUtf8,
                )
            hash = MessageDigest.getInstance("SHA-256").digest(encoded)
            return PairingAdmissionRequest(encoded, hash)
        } finally {
            Arrays.fill(hostId, 0.toByte())
            Arrays.fill(tokenId, 0.toByte())
            Arrays.fill(secret, 0.toByte())
            encoded?.let { Arrays.fill(it, 0.toByte()) }
            hash?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    override fun assembleProofFirst(
        scheme: CredentialScheme,
        proofPayload: ByteArray,
        admissionRequest: ByteArray,
    ): ByteArray =
        ProtocolV1Bridge.assembleProofFirstAdmission(
            ProtocolV1Bridge.PROFILE_PAIRING,
            scheme,
            proofPayload,
            admissionRequest,
        )

    override fun decodeResponse(responseBytes: ByteArray): PairingAdmissionResponse =
        ProtocolV1Bridge.decodePairingAdmissionResponse(responseBytes)
}

/**
 * Terminal failure categories exposed by [PairingQuicConnectionActor].
 */
enum class PairingConnectionFailure {
    /** The same Host tuple is already pairing or the process reservation budget is exhausted. */
    PAIRING_IN_PROGRESS,

    /** A durable Host ID is bound to different security state. */
    HOST_CONFLICT,

    /** Candidate Android Keystore creation or validation failed. */
    CREDENTIAL_FAILED,

    /** The actor, request codec, or native transport could not start. */
    START_FAILED,

    /** Native handshake material violated the invitation or durable Host Identity contract. */
    HANDSHAKE_FAILED,

    /** Keystore signing or proof encoding failed, timed out, or was rejected. */
    CLIENT_PROOF_FAILED,

    /** TLS did not complete before the connection-wide establishment deadline. */
    CONNECTION_TIMED_OUT,

    /** Pair response offsets, FIN, early-data status, or canonical bytes violated protocol v1. */
    PROTOCOL_FAILED,

    /** Pairing proof and response did not complete before the admission deadline. */
    ADMISSION_TIMED_OUT,

    /** Durable activation rejected or failed. */
    ACTIVATION_FAILED,

    /** The native transport closed before Pairing completed. */
    TRANSPORT_CLOSED,
}

/**
 * Published terminal Pairing state.
 */
sealed class PairingConnectionEvent {
    /**
     * Pairing is durably activated.
     *
     * @property generation Process-local transport generation.
     * @property binding Complete durable Host binding.
     * @property recoveredExisting Whether no network was needed because an exact activated result
     * was recovered after a possible response-publication loss.
     */
    class Succeeded(
        val generation: Long,
        val binding: HostSecurityBinding,
        val recoveredExisting: Boolean,
    ) : PairingConnectionEvent()

    /**
     * Pairing failed closed.
     *
     * @property generation Process-local transport generation.
     * @property reason Stable failure category.
     * @property cause Optional local diagnostic cause.
     */
    class Failed(
        val generation: Long,
        val reason: PairingConnectionFailure,
        val cause: Throwable?,
    ) : PairingConnectionEvent()
}

/**
 * Receives one terminal Pairing result on the actor thread.
 */
fun interface PairingConnectionListener {
    /**
     * Handle a successful durable binding or terminal failure.
     *
     * @param event Terminal Pairing event.
     */
    fun onEvent(event: PairingConnectionEvent)
}

/**
 * Proof-first Kotlin actor for one short-lived Pairing transport.
 *
 * <p>Construction transfers ownership of [invitation] after the constructor returns successfully.
 * All mutable protocol state is confined to one bounded executor. The actor reserves the exact
 * Host tuple, checks durable state, and creates a deterministic credential for an unpaired Host
 * before starting the network. Native callbacks only copy events into the actor, and Pairing proof
 * work runs outside the actor. A new binding succeeds only after the exact 153-byte reverse
 * response has ended, stream-zero send completion succeeded, and
 * [PairingSecurityPersistence.activate] returned. An existing endpoint refresh sends no Pair
 * messages and succeeds only after pinned Pair-ALPN TLS plus atomic routing-cache activation. It
 * is published with `recoveredExisting=false` because network I/O was required.
 *
 * @param routeHost DNS name or numeric route selected for this transaction.
 * @param routePort QUIC UDP port selected with [routeHost].
 * @param authenticateExistingEndpoint Whether a previously paired Host must authenticate the
 * selected endpoint with pinned Pair-ALPN TLS before its routing cache is refreshed.
 * @param invitation Validated invitation whose secret ownership transfers to this actor.
 * @param clientNameUtf8 Nonempty valid UTF-8 display name of at most 64 bytes.
 * @param persistence Coordinated durable store and Android Keystore boundary.
 * @param proofScheduler Process-wide bounded Pairing proof scheduler.
 * @param listener Terminal result listener.
 * @param transportFactory Instance transport factory.
 * @param admissionCodec Shared protocol codec.
 * @param reservationRegistry Process-wide Host tuple registry.
 * @param actorQueueCapacity Maximum queued actor tasks.
 * @param connectionTimeoutMillis Deadline from start until TLS completion.
 * @param admissionTimeoutMillis Deadline after TLS completion.
 */
class PairingQuicConnectionActor
    @JvmOverloads
    constructor(
        routeHost: String,
        routePort: Int,
        private val authenticateExistingEndpoint: Boolean,
        private val invitation: PairingInvitation,
        clientNameUtf8: ByteArray,
        private val persistence: PairingSecurityPersistence,
        private val proofScheduler: PairingProofScheduler,
        private val listener: PairingConnectionListener,
        transportFactory: QuicTransportFactory =
            QuicTransportFactory { NativeQuicTransport(it) },
        private val admissionCodec: PairingAdmissionCodec = NativePairingAdmissionCodec(),
        private val reservationRegistry: PairingReservationRegistry =
            ProcessPairingReservationRegistry,
        actorQueueCapacity: Int = DEFAULT_ACTOR_QUEUE_CAPACITY,
        private val connectionTimeoutMillis: Long = DEFAULT_CONNECTION_TIMEOUT_MILLIS,
        private val admissionTimeoutMillis: Long = DEFAULT_ADMISSION_TIMEOUT_MILLIS,
        threadFactory: ThreadFactory = PairingActorThreadFactory(),
        private val scheduler: ScheduledExecutorService = deadlineScheduler,
    ) : Closeable {
        private enum class State {
            NEW,
            PREPARING,
            CONNECTING,
            SIGNING,
            AWAITING_RESPONSE,
            ACTIVATING,
            SUCCEEDED,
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

                    is Data -> {
                        Arrays.fill(bytes, 0.toByte())
                    }

                    is SendComplete,
                    is Closed,
                    -> {
                        Unit
                    }
                }
            }
        }

        private val clientName = clientNameUtf8.clone()
        private val hostId = invitation.hostId
        private val hostIdentity = invitation.hostIdentity
        private val selectedEndpoint = PairedHostEndpoint(hostId, routeHost, routePort)
        private val routeHost = selectedEndpoint.routeHost
        private val routePort = selectedEndpoint.quicPort
        private val executor: ThreadPoolExecutor
        private val transportRef = AtomicReference<QuicTransport?>()
        private val startRequested = AtomicBoolean(false)
        private val closeRequested = AtomicBoolean(false)
        private val terminalPublicationLock = Any()
        private val transport: QuicTransport
        private var state = State.NEW
        private var reservation: PairingReservation? = null
        private var credential: ClientCredential? = null
        private var endpointRefreshBinding: HostSecurityBinding? = null
        private var activationCommitted = false

        @Volatile
        private var admission: PairingAdmissionRequest? = null
        private var proofCancellation: PairingProofCancellation? = null
        private var connectionTimeout: ScheduledFuture<*>? = null
        private var admissionTimeout: ScheduledFuture<*>? = null
        private val responseBytes = ByteArray(PAIRING_RESPONSE_BYTES)
        private var responseSize = 0
        private var decodedResponse: PairingAdmissionResponse? = null
        private var proofSendCompleted = false

        init {
            requireCanonicalClientName(clientName)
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
                try {
                    transportFactory.create(
                        QuicTransportListener { event ->
                            transferTransportEvent(event)
                        },
                    )
                } catch (failure: Throwable) {
                    Arrays.fill(clientName, 0.toByte())
                    Arrays.fill(hostId, 0.toByte())
                    Arrays.fill(hostIdentity, 0.toByte())
                    executor.shutdown()
                    throw failure
                }
            transportRef.set(transport)
        }

        /**
         * Begin the Pairing transaction exactly once.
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
         * Close the actor and destroy every unactivated Pairing resource.
         */
        override fun close() {
            val claimed =
                synchronized(terminalPublicationLock) {
                    closeRequested.compareAndSet(false, true)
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
            state = State.PREPARING
            try {
                reservation =
                    reservationRegistry.tryReserve(hostId, hostIdentity) ?: run {
                        fail(PairingConnectionFailure.PAIRING_IN_PROGRESS, null)
                        return
                    }
                val existing = persistence.loadBinding(hostId)
                if (closeRequested.get()) {
                    closeOnActor()
                    return
                }
                if (existing != null) {
                    recoverExisting(existing)
                    return
                }
                credential = persistence.getOrCreateCredential(hostId, hostIdentity)
                if (credential?.alias != ClientCredentialManager.aliasFor(hostId, hostIdentity)) {
                    fail(PairingConnectionFailure.CREDENTIAL_FAILED, null)
                    return
                }
                if (closeRequested.get()) {
                    closeOnActor()
                    return
                }
                admission = admissionCodec.prepare(invitation, clientName)
                invitation.close()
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
                                    fail(PairingConnectionFailure.CONNECTION_TIMED_OUT, null)
                                }
                            }
                        },
                        connectionTimeoutMillis,
                        TimeUnit.MILLISECONDS,
                    )
                val config =
                    QuicTransportConfig(
                        routeHost,
                        routePort,
                        QuicTransportProfile.PAIRING,
                        hostIdentity,
                    )
                if (closeRequested.get()) {
                    closeOnActor()
                    return
                }
                state = State.CONNECTING
                val startAccepted = transport.start(config)
                if (closeRequested.get()) {
                    closeOnActor()
                    return
                }
                if (!startAccepted) {
                    fail(PairingConnectionFailure.START_FAILED, null)
                }
            } catch (failure: Throwable) {
                if (closeRequested.get()) {
                    closeOnActor()
                } else {
                    val reason =
                        if (credential == null) {
                            PairingConnectionFailure.CREDENTIAL_FAILED
                        } else {
                            PairingConnectionFailure.START_FAILED
                        }
                    fail(reason, failure)
                }
            }
        }

        private fun recoverExisting(existing: HostSecurityBinding) {
            if (!MessageDigest.isEqual(existing.hostId, hostId) ||
                !MessageDigest.isEqual(existing.hostIdentity, hostIdentity) ||
                existing.legacyRouteUuid != null
            ) {
                fail(PairingConnectionFailure.HOST_CONFLICT, null)
                return
            }
            try {
                persistence.validateActivatedCredential(existing)
            } catch (failure: Throwable) {
                fail(PairingConnectionFailure.CREDENTIAL_FAILED, failure)
                return
            }
            if (authenticateExistingEndpoint) {
                startExistingEndpointAuthentication(existing)
                return
            }
            activationCommitted = true
            completeSuccess(existing, true)
        }

        /**
         * Authenticate a newly selected route for an existing security binding without consuming
         * invitation material or sending Pair protocol messages.
         *
         * @param existing Exact durable binding whose identity pins the TLS connection.
         */
        private fun startExistingEndpointAuthentication(existing: HostSecurityBinding) {
            endpointRefreshBinding = existing
            try {
                if (closeRequested.get()) {
                    closeOnActor()
                    return
                }
                invitation.close()
                connectionTimeout =
                    scheduler.schedule(
                        {
                            submitDeadline {
                                if (closeRequested.get()) {
                                    closeOnActor()
                                } else if (state == State.CONNECTING) {
                                    fail(PairingConnectionFailure.CONNECTION_TIMED_OUT, null)
                                }
                            }
                        },
                        connectionTimeoutMillis,
                        TimeUnit.MILLISECONDS,
                    )
                val durableHostIdentity = existing.hostIdentity
                val config =
                    try {
                        QuicTransportConfig(
                            routeHost,
                            routePort,
                            QuicTransportProfile.PAIRING,
                            durableHostIdentity,
                        )
                    } finally {
                        Arrays.fill(durableHostIdentity, 0.toByte())
                    }
                if (closeRequested.get()) {
                    closeOnActor()
                    return
                }
                state = State.CONNECTING
                val startAccepted = transport.start(config)
                if (closeRequested.get()) {
                    closeOnActor()
                    return
                }
                if (!startAccepted) {
                    fail(PairingConnectionFailure.START_FAILED, null)
                }
            } catch (failure: Throwable) {
                if (closeRequested.get()) {
                    closeOnActor()
                } else {
                    fail(PairingConnectionFailure.START_FAILED, failure)
                }
            }
        }

        private fun transferTransportEvent(event: QuicTransportEvent) {
            if (event.generation != transport.generation || closeRequested.get()) {
                return
            }
            if (
                event is QuicTransportEvent.CursorRecord ||
                event is QuicTransportEvent.VideoAccessUnit ||
                event is QuicTransportEvent.VideoRecoveryRequired ||
                event is QuicTransportEvent.AudioPcmBlock ||
                event is QuicTransportEvent.DirectInputSenderReady ||
                event is QuicTransportEvent.ResumptionTicket ||
                (event is QuicTransportEvent.HandshakeComplete && event.resumed)
            ) {
                if (!submitActor {
                        fail(PairingConnectionFailure.PROTOCOL_FAILED, null)
                    }
                ) {
                    cancelOutsideActor()
                }
                return
            }
            val owned =
                when (event) {
                    is QuicTransportEvent.HandshakeComplete -> {
                        OwnedTransportEvent.Handshake(
                            event.copyExporter(),
                            event.copyPeerSpkiSha256(),
                        )
                    }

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

                    is QuicTransportEvent.CursorRecord,
                    is QuicTransportEvent.VideoAccessUnit -> {
                        error("Video event passed the Pairing profile guard")
                    }

                    is QuicTransportEvent.VideoRecoveryRequired -> {
                        error("Video recovery event passed the Pairing profile guard")
                    }

                    is QuicTransportEvent.AudioPcmBlock -> {
                        error("Audio event passed the Pairing profile guard")
                    }

                    is QuicTransportEvent.DirectInputSenderReady -> {
                        error("input sender event passed the Pairing profile guard")
                    }

                    is QuicTransportEvent.ResumptionTicket -> {
                        error("resumption ticket passed the Pairing profile guard")
                    }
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
                }
            ) {
                owned.clear()
                cancelOutsideActor()
            }
        }

        private fun handleTransportEvent(event: OwnedTransportEvent) {
            when (event) {
                is OwnedTransportEvent.Handshake -> {
                    handleHandshake(event)
                }

                is OwnedTransportEvent.Data -> {
                    handleData(event)
                }

                is OwnedTransportEvent.SendComplete -> {
                    handleSendComplete(event)
                }

                is OwnedTransportEvent.Closed -> {
                    if (state != State.FAILED &&
                        state != State.CLOSED &&
                        state != State.SUCCEEDED
                    ) {
                        fail(
                            PairingConnectionFailure.TRANSPORT_CLOSED,
                            IllegalStateException(
                                "Native transport closed with status ${event.status}, code ${event.appCode}",
                            ),
                        )
                    }
                }
            }
        }

        private fun handleHandshake(event: OwnedTransportEvent.Handshake) {
            endpointRefreshBinding?.let {
                handleEndpointRefreshHandshake(event, it)
                return
            }
            if (state != State.CONNECTING ||
                event.exporter.size != SHA256_BYTES ||
                event.peerSpki.size != SHA256_BYTES ||
                !MessageDigest.isEqual(hostIdentity, event.peerSpki)
            ) {
                fail(PairingConnectionFailure.HANDSHAKE_FAILED, null)
                return
            }
            val request =
                admission ?: run {
                    fail(PairingConnectionFailure.HANDSHAKE_FAILED, null)
                    return
                }
            val candidate =
                credential ?: run {
                    fail(PairingConnectionFailure.HANDSHAKE_FAILED, null)
                    return
                }
            connectionTimeout?.cancel(false)
            connectionTimeout = null
            val admissionHash = request.copyAdmissionHash()
            val exporter = event.exporter.clone()
            try {
                admissionTimeout =
                    scheduler.schedule(
                        {
                            submitDeadline {
                                if (closeRequested.get()) {
                                    closeOnActor()
                                } else if (state != State.SUCCEEDED &&
                                    state != State.FAILED &&
                                    state != State.CLOSED
                                ) {
                                    fail(PairingConnectionFailure.ADMISSION_TIMED_OUT, null)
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
                proofCancellation =
                    proofScheduler.submit(
                        transport.generation,
                        invitation,
                        candidate,
                        exporter,
                        admissionHash,
                        executor,
                        ClientProofCallback { completion ->
                            handleProofCompletion(completion)
                        },
                    )
                if (closeRequested.get()) {
                    closeOnActor()
                }
            } catch (failure: Throwable) {
                if (closeRequested.get()) {
                    closeOnActor()
                } else {
                    fail(PairingConnectionFailure.CLIENT_PROOF_FAILED, failure)
                }
            } finally {
                Arrays.fill(exporter, 0.toByte())
                Arrays.fill(admissionHash, 0.toByte())
            }
        }

        /**
         * Authorize a routing-cache refresh from a pinned Pair-ALPN TLS handshake.
         *
         * <p>No Client Proof, Pair request, invitation token, or invitation secret participates in
         * this path. The exact existing security binding remains unchanged.
         *
         * @param event Owned TLS handshake material.
         * @param existing Exact durable binding loaded before network I/O.
         */
        private fun handleEndpointRefreshHandshake(
            event: OwnedTransportEvent.Handshake,
            existing: HostSecurityBinding,
        ) {
            val durableHostIdentity = existing.hostIdentity
            try {
                if (state != State.CONNECTING ||
                    event.exporter.size != SHA256_BYTES ||
                    event.peerSpki.size != SHA256_BYTES ||
                    !MessageDigest.isEqual(durableHostIdentity, event.peerSpki)
                ) {
                    fail(PairingConnectionFailure.HANDSHAKE_FAILED, null)
                    return
                }
                connectionTimeout?.cancel(false)
                connectionTimeout = null
                if (closeRequested.get()) {
                    closeOnActor()
                    return
                }
                state = State.ACTIVATING
                persistence.activate(existing, selectedEndpoint)
                activationCommitted = true
                if (closeRequested.get()) {
                    closeOnActor()
                } else {
                    completeSuccess(existing, recoveredExisting = false)
                }
            } catch (failure: Throwable) {
                if (closeRequested.get()) {
                    closeOnActor()
                } else {
                    fail(PairingConnectionFailure.ACTIVATION_FAILED, failure)
                }
            } finally {
                Arrays.fill(durableHostIdentity, 0.toByte())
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
            if (completion.generation != transport.generation ||
                completion.kind != ClientProofKind.PAIRING ||
                state != State.SIGNING
            ) {
                if (completion is ClientProofCompletion.Success) {
                    completion.close()
                }
                fail(PairingConnectionFailure.CLIENT_PROOF_FAILED, null)
                return
            }
            proofCancellation = null
            if (completion !is ClientProofCompletion.Success) {
                fail(PairingConnectionFailure.CLIENT_PROOF_FAILED, completionFailure(completion))
                return
            }

            var proofPayload: ByteArray? = null
            var admissionRequest: ByteArray? = null
            try {
                proofPayload = completion.getPayload()
                admissionRequest = admission?.copyRequestBytes()
                val candidate = credential
                if (admissionRequest == null || candidate == null) {
                    fail(PairingConnectionFailure.CLIENT_PROOF_FAILED, null)
                    return
                }
                val batch =
                    admissionCodec.assembleProofFirst(
                        candidate.scheme,
                        proofPayload,
                        admissionRequest,
                    )
                try {
                    if (closeRequested.get()) {
                        closeOnActor()
                        return
                    }
                    state = State.AWAITING_RESPONSE
                    if (!transport.sendStream0(batch, true, PROOF_SEND_TAG)) {
                        fail(PairingConnectionFailure.PROTOCOL_FAILED, null)
                        return
                    }
                    if (closeRequested.get()) {
                        closeOnActor()
                    }
                } finally {
                    Arrays.fill(batch, 0.toByte())
                }
            } catch (failure: Throwable) {
                if (closeRequested.get()) {
                    closeOnActor()
                } else {
                    fail(PairingConnectionFailure.CLIENT_PROOF_FAILED, failure)
                }
            } finally {
                proofPayload?.let { Arrays.fill(it, 0.toByte()) }
                admissionRequest?.let { Arrays.fill(it, 0.toByte()) }
                completion.close()
            }
        }

        private fun handleData(event: OwnedTransportEvent.Data) {
            if (state != State.AWAITING_RESPONSE ||
                decodedResponse != null ||
                event.early ||
                event.offset != responseSize.toLong() ||
                event.bytes.isEmpty() ||
                event.bytes.size > responseBytes.size - responseSize
            ) {
                fail(PairingConnectionFailure.PROTOCOL_FAILED, null)
                return
            }
            val nextSize = responseSize + event.bytes.size
            val isFinalFragment = nextSize == responseBytes.size
            if (event.fin != isFinalFragment) {
                fail(PairingConnectionFailure.PROTOCOL_FAILED, null)
                return
            }
            System.arraycopy(event.bytes, 0, responseBytes, responseSize, event.bytes.size)
            responseSize = nextSize
            if (!isFinalFragment) {
                return
            }

            try {
                val encodedResponse = responseBytes.clone()
                decodedResponse =
                    try {
                        admissionCodec.decodeResponse(encodedResponse)
                    } finally {
                        Arrays.fill(encodedResponse, 0.toByte())
                    }
                Arrays.fill(responseBytes, 0.toByte())
                if (closeRequested.get()) {
                    closeOnActor()
                    return
                }
                val response = decodedResponse
                if (response == null || !MessageDigest.isEqual(hostId, response.hostId)) {
                    fail(PairingConnectionFailure.PROTOCOL_FAILED, null)
                    return
                }
                maybeActivate()
            } catch (failure: Throwable) {
                if (closeRequested.get()) {
                    closeOnActor()
                } else {
                    fail(PairingConnectionFailure.PROTOCOL_FAILED, failure)
                }
            }
        }

        private fun handleSendComplete(event: OwnedTransportEvent.SendComplete) {
            if (state != State.AWAITING_RESPONSE ||
                event.tag != PROOF_SEND_TAG ||
                event.status != QuicNativeStatus.SUCCESS ||
                proofSendCompleted
            ) {
                fail(PairingConnectionFailure.PROTOCOL_FAILED, null)
                return
            }
            proofSendCompleted = true
            maybeActivate()
        }

        private fun maybeActivate() {
            val response = decodedResponse ?: return
            if (!proofSendCompleted || state != State.AWAITING_RESPONSE) {
                return
            }
            if (closeRequested.get()) {
                closeOnActor()
                return
            }
            val candidate =
                credential ?: run {
                    fail(PairingConnectionFailure.ACTIVATION_FAILED, null)
                    return
                }
            state = State.ACTIVATING
            val principalId = response.principalId
            val responseHostId = response.hostId
            val credentialDigest = candidate.digest
            try {
                if (!MessageDigest.isEqual(hostId, responseHostId)) {
                    fail(PairingConnectionFailure.PROTOCOL_FAILED, null)
                    return
                }
                val binding =
                    HostSecurityBinding(
                        hostId,
                        hostIdentity,
                        principalId,
                        candidate.alias,
                        candidate.scheme,
                        credentialDigest,
                        response.credentialEpoch,
                        response.authorizationGeneration,
                        response.grantedAcl,
                        response.instanceVisibility,
                        null,
                    )
                persistence.activate(
                    binding,
                    selectedEndpoint,
                )
                activationCommitted = true
                completeSuccess(binding, false)
            } catch (failure: Throwable) {
                if (closeRequested.get()) {
                    closeOnActor()
                } else {
                    fail(PairingConnectionFailure.ACTIVATION_FAILED, failure)
                }
            } finally {
                Arrays.fill(principalId, 0.toByte())
                Arrays.fill(responseHostId, 0.toByte())
                Arrays.fill(credentialDigest, 0.toByte())
            }
        }

        private fun completeSuccess(
            binding: HostSecurityBinding,
            recoveredExisting: Boolean,
        ) {
            if (state == State.SUCCEEDED || state == State.FAILED || state == State.CLOSED) {
                return
            }
            state = State.SUCCEEDED
            val cleanupFailure = cleanupTerminal(NORMAL_CLOSE_CODE)
            try {
                if (!closeRequested.get()) {
                    publishIfOpen(
                        PairingConnectionEvent.Succeeded(
                            transport.generation,
                            binding,
                            recoveredExisting,
                        ),
                    )
                }
            } finally {
                executor.shutdown()
            }
            cleanupFailure.get()?.let {
                if (isFatal(it)) {
                    throw it
                }
            }
        }

        private fun completionFailure(completion: ClientProofCompletion): Throwable =
            when (completion) {
                is ClientProofCompletion.SigningFailed -> {
                    completion.cause
                }

                is ClientProofCompletion.TimedOut -> {
                    IllegalStateException("Pairing Client Proof timed out")
                }

                is ClientProofCompletion.Cancelled -> {
                    IllegalStateException("Pairing Client Proof was cancelled")
                }

                is ClientProofCompletion.Rejected -> {
                    IllegalStateException("Pairing Client Proof was rejected: ${completion.reason}")
                }

                is ClientProofCompletion.Success -> {
                    IllegalStateException("Unexpected successful proof disposition")
                }
            }

        private fun fail(
            reason: PairingConnectionFailure,
            cause: Throwable?,
        ) {
            if (state == State.FAILED || state == State.CLOSED || state == State.SUCCEEDED) {
                return
            }
            state = State.FAILED
            val cleanupFailure = cleanupTerminal(applicationCloseCode(reason))
            val combinedCause = mergeDiagnostic(cause, cleanupFailure.get())
            try {
                publishIfOpen(
                    PairingConnectionEvent.Failed(
                        transport.generation,
                        reason,
                        combinedCause,
                    ),
                )
            } finally {
                executor.shutdown()
            }
            cleanupFailure.get()?.let {
                if (isFatal(it)) {
                    throw it
                }
            }
        }

        private fun closeOnActor() {
            if (state == State.CLOSED || state == State.FAILED || state == State.SUCCEEDED) {
                executor.shutdown()
                return
            }
            state = State.CLOSED
            val cleanupFailure = cleanupTerminal(NORMAL_CLOSE_CODE)
            executor.shutdown()
            cleanupFailure.get()?.let {
                if (isFatal(it)) {
                    throw it
                }
            }
        }

        /**
         * Run every terminal cleanup action and retain the first failure.
         *
         * <p>The native owner is closed after volatile bytes are destroyed but before candidate
         * deletion, because Android Keystore deletion may wait for an already-running signature.
         *
         * @param appCode Protocol-v1 application close code.
         * @return Atomic holder containing the first cleanup failure, if any.
         */
        private fun cleanupTerminal(appCode: Long): AtomicReference<Throwable?> {
            val retained = AtomicReference<Throwable?>()
            cleanupAction(retained) {
                connectionTimeout?.cancel(false)
            }
            connectionTimeout = null
            cleanupAction(retained) {
                admissionTimeout?.cancel(false)
            }
            admissionTimeout = null
            val cancellation = proofCancellation
            proofCancellation = null
            cleanupAction(retained) {
                cancellation?.cancel()
            }
            cleanupAction(retained) {
                proofScheduler.cancelGeneration(transport.generation)
            }
            val request = admission
            admission = null
            cleanupAction(retained) {
                request?.close()
            }
            cleanupAction(retained) {
                invitation.close()
            }
            val candidate = credential
            credential = null
            endpointRefreshBinding = null
            decodedResponse = null
            Arrays.fill(responseBytes, 0.toByte())
            Arrays.fill(clientName, 0.toByte())
            cleanupAction(retained) {
                closeTransportOnce(appCode)
            }
            if (!activationCommitted && candidate != null) {
                cleanupAction(retained) {
                    persistence.discardUnlessActivated(hostId, candidate)
                }
            }
            val lease = reservation
            reservation = null
            cleanupAction(retained) {
                lease?.close()
            }
            Arrays.fill(hostId, 0.toByte())
            Arrays.fill(hostIdentity, 0.toByte())
            return retained
        }

        private fun cleanupAction(
            retained: AtomicReference<Throwable?>,
            action: () -> Unit,
        ) {
            try {
                action()
            } catch (failure: Throwable) {
                retained.set(appendFailure(retained.get(), failure))
            }
        }

        /**
         * Fail-close when the bounded actor cannot accept a terminal command.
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
                closeTransportOnce(NORMAL_CLOSE_CODE)
            } catch (failure: Throwable) {
                if (isFatal(failure)) {
                    fatalFailure = appendFailure(fatalFailure, failure)
                }
            }
            executor.shutdown()
            fatalFailure?.let { throw it }
        }

        private fun publishIfOpen(event: PairingConnectionEvent): Boolean =
            synchronized(terminalPublicationLock) {
                if (closeRequested.get()) {
                    false
                } else {
                    listener.onEvent(event)
                    true
                }
            }

        private fun closeTransportOnce(appCode: Long) {
            transportRef.getAndSet(null)?.close(appCode)
        }

        private fun isFatal(failure: Throwable): Boolean = failure is VirtualMachineError || failure is ThreadDeath

        private fun appendFailure(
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
                    // Diagnostic aggregation must never interrupt terminal cleanup.
                }
            }
            return current
        }

        private fun mergeDiagnostic(
            cause: Throwable?,
            cleanupFailure: Throwable?,
        ): Throwable? {
            if (cause == null) {
                return cleanupFailure
            }
            if (cleanupFailure != null && cleanupFailure !== cause) {
                try {
                    cause.addSuppressed(cleanupFailure)
                } catch (_: Throwable) {
                    // Diagnostics are best effort after all security cleanup has run.
                }
            }
            return cause
        }

        private fun applicationCloseCode(reason: PairingConnectionFailure): Long =
            when (reason) {
                PairingConnectionFailure.CLIENT_PROOF_FAILED,
                PairingConnectionFailure.CREDENTIAL_FAILED,
                PairingConnectionFailure.HOST_CONFLICT,
                -> AUTHENTICATION_FAILURE_CODE

                PairingConnectionFailure.PROTOCOL_FAILED,
                PairingConnectionFailure.HANDSHAKE_FAILED,
                PairingConnectionFailure.ACTIVATION_FAILED,
                -> PROTOCOL_VIOLATION_CODE

                PairingConnectionFailure.CONNECTION_TIMED_OUT,
                PairingConnectionFailure.ADMISSION_TIMED_OUT,
                -> IDLE_TIMEOUT_CODE

                PairingConnectionFailure.PAIRING_IN_PROGRESS,
                PairingConnectionFailure.START_FAILED,
                PairingConnectionFailure.TRANSPORT_CLOSED,
                -> NORMAL_CLOSE_CODE
            }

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
            const val SHA256_BYTES = 32
            const val PAIRING_RESPONSE_BYTES = 2 * 24 + 105
            const val PROOF_SEND_TAG = 1L
            const val NORMAL_CLOSE_CODE = 0x1000L
            const val PROTOCOL_VIOLATION_CODE = 0x1001L
            const val AUTHENTICATION_FAILURE_CODE = 0x1002L
            const val IDLE_TIMEOUT_CODE = 0x1005L

            val deadlineScheduler: ScheduledExecutorService =
                Executors.newSingleThreadScheduledExecutor {
                    Thread(it, "quic-pairing-deadlines").apply {
                        isDaemon = true
                    }
                }
        }

        private class PairingActorThreadFactory : ThreadFactory {
            override fun newThread(runnable: Runnable): Thread =
                Thread(runnable, "quic-pairing-actor").apply {
                    isDaemon = true
                }
        }
    }

/**
 * Require the exact protocol-v1 Client display-name domain.
 *
 * @param clientNameUtf8 Candidate UTF-8 bytes.
 */
private fun requireCanonicalClientName(clientNameUtf8: ByteArray) {
    require(clientNameUtf8.isNotEmpty() && clientNameUtf8.size <= 64) {
        "clientNameUtf8 must contain between 1 and 64 bytes"
    }
    require(clientNameUtf8.none { it == 0.toByte() }) {
        "clientNameUtf8 must not contain NUL"
    }
    try {
        StandardCharsets.UTF_8
            .newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(clientNameUtf8))
    } catch (failure: java.nio.charset.CharacterCodingException) {
        throw IllegalArgumentException("clientNameUtf8 must be valid UTF-8", failure)
    }
}
