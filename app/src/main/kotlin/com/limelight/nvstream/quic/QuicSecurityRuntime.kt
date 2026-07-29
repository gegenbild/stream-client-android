package com.limelight.nvstream.quic

import android.content.Context
import android.os.Handler
import android.os.Looper
import java.io.Closeable
import java.util.Arrays
import java.util.LinkedHashMap
import java.util.Locale
import java.util.UUID
import java.util.concurrent.Executor
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Non-sensitive phase of a process-local pairing invitation session.
 */
enum class PairingSessionPhase {
    /** The invitation is parsed and awaiting explicit user confirmation. */
    REVIEW,

    /** The user confirmed and the proof-first Pairing actor owns the invitation. */
    CONNECTING,
}

/**
 * Non-sensitive presentation snapshot for one pairing invitation.
 *
 * @property sessionId Opaque process-local identifier safe to retain across Activity rotation.
 * @property hostId Canonical Host UUID text.
 * @property hostIdentityFingerprint Short display fingerprint of the pinned Host identity.
 * @property port Invitation UDP port.
 * @property route Selected canonical route, or `null` when user input is required.
 * @property routeSource Provenance of [route], or `null` when user input is required.
 * @property phase Current non-terminal session phase.
 */
data class PairingSessionSnapshot(
    val sessionId: String,
    val hostId: String,
    val hostIdentityFingerprint: String,
    val port: Int,
    val route: String?,
    val routeSource: PairingRouteSource?,
    val phase: PairingSessionPhase,
)

/**
 * Non-sensitive update delivered to a pairing invitation UI.
 */
sealed class PairingSessionUpdate {
    /**
     * The session remains active.
     *
     * @property snapshot Current presentation state.
     */
    class Active(
        val snapshot: PairingSessionSnapshot,
    ) : PairingSessionUpdate()

    /**
     * The Host security binding was durably activated.
     *
     * @property recoveredExisting Whether an exact binding was recovered without new network I/O.
     */
    class Succeeded(
        val recoveredExisting: Boolean,
    ) : PairingSessionUpdate()

    /**
     * Pairing failed closed.
     *
     * @property reason Stable failure category. No exception or secret is retained.
     */
    class Failed(
        val reason: PairingConnectionFailure,
    ) : PairingSessionUpdate()

    /** The runtime no longer has this session, normally because the process restarted. */
    data object Missing : PairingSessionUpdate()

    /** The session was explicitly cancelled and all owned state is being destroyed. */
    data object Cancelled : PairingSessionUpdate()
}

/**
 * Receives pairing session updates on the runtime's callback executor.
 */
fun interface PairingSessionListener {
    /**
     * Handle one non-sensitive state update.
     *
     * @param update Current state or terminal result.
     */
    fun onUpdate(update: PairingSessionUpdate)
}

/**
 * Removes one pairing UI observer without changing the underlying pairing session.
 */
fun interface PairingSessionSubscription : Closeable {
    /**
     * Stop future callbacks to this observer. This operation is idempotent.
     */
    override fun close()
}

/**
 * Result of asking a review session to begin network pairing.
 */
enum class PairingSessionStartResult {
    /** The actor accepted its start command. */
    STARTED,

    /** No active session exists for the supplied process-local identifier. */
    MISSING,

    /** The session had already left the review phase. */
    ALREADY_STARTED,

    /** Actor construction or its start command failed and the session was removed. */
    FAILED_TO_START,
}

/**
 * Minimal ownership boundary around one Pairing actor.
 */
internal interface PairingSessionActor : Closeable {
    /**
     * Begin actor processing exactly once.
     *
     * @return Whether the actor accepted its start command.
     */
    fun start(): Boolean

    /**
     * Destroy actor-owned state and close the transport.
     */
    override fun close()
}

/**
 * Constructs the one connection actor to which an invitation is transferred.
 */
internal fun interface PairingSessionActorFactory {
    /**
     * Create an actor without starting network I/O.
     *
     * <p>Ownership of [invitation] transfers only if this method returns successfully.
     *
     * @param routeHost Validated canonical network route.
     * @param invitation Secret-owning invitation.
     * @param clientNameUtf8 Canonical client display name.
     * @param listener Terminal actor result.
     * @return Unstarted actor owner.
     */
    fun create(
        routeHost: String,
        invitation: PairingInvitation,
        clientNameUtf8: ByteArray,
        listener: PairingConnectionListener,
    ): PairingSessionActor
}

/**
 * Process-level owner of Artemis protocol-v1 security services and connection sessions.
 *
 * <p>Production creates exactly one instance from `ArtemisApplication`. It exclusively owns the
 * Host binding database, Android Keystore manager, proof signer, bounded proof worker,
 * persistence coordinator, both proof-scheduler adapters, every parsed invitation, every Pairing
 * actor, and every Streaming actor. Activities receive only presentation snapshots and opaque
 * process-local session identifiers.
 *
 * @param hostSecurityStore Dedicated fail-closed Host binding store.
 * @param credentialManager Android Keystore credential manager.
 * @param clientProofSigner Synchronous proof constructor.
 * @param clientProofWorkQueue Process-wide bounded proof worker.
 * @param pairingPersistence Cross-resource activation coordinator.
 * @param pairingProofScheduler Pairing proof scheduler adapter.
 * @param streamingProofScheduler Streaming proof scheduler sharing the same bounded worker.
 * @param actorFactory Unstarted Pairing actor factory.
 * @param streamingSessions Runtime-owned Streaming actor lifecycle manager.
 * @param callbackExecutor Main-thread callback executor in production.
 * @param maximumSessions Maximum retained review plus connecting sessions.
 */
class QuicSecurityRuntime private constructor(
    private val hostSecurityStore: HostSecurityStore?,
    private val credentialManager: ClientCredentialManager?,
    private val clientProofSigner: ClientProofSigner?,
    private val clientProofWorkQueue: ClientProofWorkQueue?,
    private val pairingPersistence: AndroidPairingSecurityPersistence?,
    private val pairingProofScheduler: ClientProofQueuePairingScheduler?,
    private val streamingProofScheduler: ClientProofQueueScheduler?,
    private val actorFactory: PairingSessionActorFactory,
    private val streamingSessions: StreamingSessionRuntime,
    private val callbackExecutor: Executor,
    private val maximumSessions: Int,
) : Closeable {
    private class Session(
        val id: String,
        var invitation: PairingInvitation?,
        val hostId: String,
        val hostIdentityFingerprint: String,
        val port: Int,
        var route: PairingRoute?,
    ) {
        val observers = LinkedHashMap<Long, PairingSessionListener>()
        var phase = PairingSessionPhase.REVIEW
        var actor: PairingSessionActor? = null

        fun snapshot(): PairingSessionSnapshot =
            PairingSessionSnapshot(
                id,
                hostId,
                hostIdentityFingerprint,
                port,
                route?.host,
                route?.source,
                phase,
            )
    }

    private val closed = AtomicBoolean(false)
    private val sessions = LinkedHashMap<String, Session>()
    private val terminalResults =
        object : LinkedHashMap<String, PairingSessionUpdate>(16, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, PairingSessionUpdate>?): Boolean =
                size > maximumSessions * TERMINAL_RESULT_MULTIPLIER
        }
    private var nextObserverId = 1L

    init {
        require(maximumSessions in 1..MAXIMUM_SESSIONS) {
            "maximumSessions must be between 1 and $MAXIMUM_SESSIONS"
        }
    }

    /**
     * Start one authenticated Streaming session from an exact durable Host binding.
     *
     * <p>The runtime reserves the cryptographic Host ID before loading the binding. A route is
     * never accepted as identity, and at most one starting, ready, or closing session may exist
     * for one Host ID.
     *
     * @param request Validated immutable Streaming request.
     * @param listener Ordered state and promoted control-data listener on the callback executor.
     * @return Typed start disposition containing a caller-closeable handle on success.
     * @throws IllegalStateException If the process runtime is closed.
     */
    @JvmOverloads
    fun startStreamingSession(
        request: StreamingSessionRequest,
        listener: StreamingSessionListener = StreamingSessionListener {},
    ): StreamingSessionStartResult {
        check(!closed.get()) {
            "QUIC security runtime is closed"
        }
        return streamingSessions.start(request, listener)
    }

    /**
     * Parse and retain one external invitation without starting network I/O.
     *
     * <p>The complete URI is used only for strict parsing and is never retained. The returned
     * snapshot contains no token, fragment, invitation secret, or full URI.
     *
     * @param uri Complete canonical protocol-v1 invitation.
     * @param explicitRoute Optional route supplied by a trusted in-app Host record.
     * @return New non-sensitive review snapshot.
     * @throws IllegalArgumentException If the invitation or selected route is invalid.
     * @throws IllegalStateException If the runtime is closed or its session budget is exhausted.
     */
    @JvmOverloads
    fun openInvitation(
        uri: String,
        explicitRoute: String? = null,
    ): PairingSessionSnapshot {
        check(!closed.get()) {
            "QUIC security runtime is closed"
        }
        synchronized(this) {
            check(sessions.size < maximumSessions) {
                "Too many pairing sessions are active"
            }
        }

        val invitation = PairingInvitation.parse(uri)
        var retained = false
        try {
            val route =
                PairingRouteResolver.resolve(
                    explicitRoute,
                    invitation.hostHint,
                    null,
                )
            val hostId = invitation.hostId
            val hostIdentity = invitation.hostIdentity
            try {
                val session =
                    Session(
                        newSessionId(),
                        invitation,
                        formatHostId(hostId),
                        formatFingerprint(hostIdentity),
                        invitation.port,
                        route,
                    )
                synchronized(this) {
                    check(!closed.get()) {
                        "QUIC security runtime is closed"
                    }
                    check(sessions.size < maximumSessions) {
                        "Too many pairing sessions are active"
                    }
                    sessions[session.id] = session
                }
                retained = true
                return session.snapshot()
            } finally {
                Arrays.fill(hostId, 0.toByte())
                Arrays.fill(hostIdentity, 0.toByte())
            }
        } finally {
            if (!retained) {
                invitation.close()
            }
        }
    }

    /**
     * Get the current non-sensitive snapshot without subscribing.
     *
     * @param sessionId Opaque process-local identifier.
     * @return Active snapshot, or `null` after termination, cancellation, or process restart.
     */
    @Synchronized
    fun getSnapshot(sessionId: String): PairingSessionSnapshot? = sessions[sessionId]?.snapshot()

    /**
     * Subscribe to one active session or retained non-sensitive terminal result.
     *
     * <p>The initial callback and every later callback use the runtime callback executor. Closing
     * the returned subscription never cancels pairing.
     *
     * @param sessionId Opaque process-local identifier.
     * @param listener Observer.
     * @return Idempotent observer lease.
     */
    fun subscribe(
        sessionId: String,
        listener: PairingSessionListener,
    ): PairingSessionSubscription {
        val subscriptionClosed = AtomicBoolean(false)
        val guardedListener =
            PairingSessionListener { update ->
                if (!subscriptionClosed.get()) {
                    listener.onUpdate(update)
                }
            }
        val observerId: Long
        val initial: PairingSessionUpdate
        synchronized(this) {
            val session = sessions[sessionId]
            if (session != null) {
                check(session.observers.size < MAXIMUM_OBSERVERS_PER_SESSION) {
                    "Too many observers are attached to this pairing session"
                }
                observerId = nextObserverId++
                session.observers[observerId] = guardedListener
                initial = PairingSessionUpdate.Active(session.snapshot())
            } else {
                observerId = NO_OBSERVER
                initial = terminalResults[sessionId] ?: PairingSessionUpdate.Missing
            }
            dispatch(guardedListener, initial)
        }
        return PairingSessionSubscription {
            if (subscriptionClosed.compareAndSet(false, true) && observerId != NO_OBSERVER) {
                synchronized(this) {
                    sessions[sessionId]?.observers?.remove(observerId)
                }
            }
        }
    }

    /**
     * Confirm a review session and transfer its invitation to a Pairing actor.
     *
     * <p>No actor is constructed, credential created, or network operation started before this
     * method. The explicit or invitation route captured at session creation has priority over
     * [manualRoute]. The URI authority is never consulted.
     *
     * @param sessionId Opaque process-local identifier.
     * @param manualRoute User-entered route required only when the invitation had no route.
     * @param clientNameUtf8 Canonical UTF-8 client display name.
     * @return Start disposition.
     * @throws IllegalArgumentException If no valid route is available.
     */
    fun confirm(
        sessionId: String,
        manualRoute: String?,
        clientNameUtf8: ByteArray,
    ): PairingSessionStartResult {
        check(!closed.get()) {
            "QUIC security runtime is closed"
        }
        val actor: PairingSessionActor
        val observers: List<PairingSessionListener>
        val connecting: PairingSessionUpdate.Active
        val clientName = clientNameUtf8.clone()
        try {
            synchronized(this) {
                val session = sessions[sessionId] ?: return PairingSessionStartResult.MISSING
                if (session.phase != PairingSessionPhase.REVIEW) {
                    return PairingSessionStartResult.ALREADY_STARTED
                }
                val route =
                    session.route
                        ?: PairingRouteResolver.resolve(null, null, manualRoute)
                        ?: throw IllegalArgumentException("A manual pairing route is required")
                val invitation =
                    session.invitation
                        ?: throw IllegalStateException("Pairing invitation ownership was lost")
                actor =
                    try {
                        actorFactory.create(
                            route.host,
                            invitation,
                            clientName,
                            PairingConnectionListener { event ->
                                completeFromActor(sessionId, event)
                            },
                        )
                    } catch (failure: Throwable) {
                        if (isFatal(failure)) {
                            throw failure
                        }
                        val constructionObservers = session.observers.values.toList()
                        failConstructionLocked(session)
                        dispatch(
                            constructionObservers,
                            PairingSessionUpdate.Failed(PairingConnectionFailure.START_FAILED),
                        )
                        return PairingSessionStartResult.FAILED_TO_START
                    }
                session.invitation = null
                session.actor = actor
                session.route = route
                session.phase = PairingSessionPhase.CONNECTING
                connecting = PairingSessionUpdate.Active(session.snapshot())
                observers = session.observers.values.toList()
            }
        } finally {
            Arrays.fill(clientName, 0.toByte())
        }

        dispatch(observers, connecting)
        val accepted =
            synchronized(this) {
                if (sessions[sessionId]?.actor !== actor) {
                    false
                } else {
                    try {
                        actor.start()
                    } catch (failure: Throwable) {
                        if (isFatal(failure)) {
                            throw failure
                        }
                        false
                    }
                }
            }
        if (!accepted) {
            failStart(sessionId)
            try {
                actor.close()
            } catch (failure: Throwable) {
                if (isFatal(failure)) {
                    throw failure
                }
            }
            return PairingSessionStartResult.FAILED_TO_START
        }
        return PairingSessionStartResult.STARTED
    }

    /**
     * Cancel a review or connecting session and destroy every owned resource.
     *
     * @param sessionId Opaque process-local identifier.
     * @return Whether an active session or retained terminal result was removed.
     */
    fun cancel(sessionId: String): Boolean {
        val session: Session?
        val removedResult: Boolean
        synchronized(this) {
            session = sessions.remove(sessionId)
            removedResult = terminalResults.remove(sessionId) != null
        }
        if (session == null) {
            return removedResult
        }
        dispatch(session.observers.values.toList(), PairingSessionUpdate.Cancelled)
        session.invitation?.close()
        try {
            session.actor?.close()
        } catch (failure: Throwable) {
            if (isFatal(failure)) {
                throw failure
            }
        }
        session.observers.clear()
        return true
    }

    /**
     * Forget a non-sensitive terminal presentation result after the UI acknowledges it.
     *
     * @param sessionId Opaque process-local identifier.
     * @return Whether a terminal result was removed.
     */
    @Synchronized
    fun dismissResult(sessionId: String): Boolean = terminalResults.remove(sessionId) != null

    /**
     * Cancel every session, close the proof worker, and close the Host security database.
     *
     * <p>Production keeps the runtime for the process lifetime. This method exists for explicit
     * process-service teardown and deterministic tests.
     */
    override fun close() {
        if (!closed.compareAndSet(false, true)) {
            return
        }
        val ownedSessions: List<Session>
        synchronized(this) {
            ownedSessions = sessions.values.toList()
            sessions.clear()
            terminalResults.clear()
        }
        var fatalFailure: Throwable? = null
        for (session in ownedSessions) {
            dispatch(session.observers.values.toList(), PairingSessionUpdate.Cancelled)
            session.invitation?.close()
            try {
                session.actor?.close()
            } catch (failure: Throwable) {
                if (isFatal(failure)) {
                    fatalFailure = appendRuntimeFailure(fatalFailure, failure)
                }
            }
            session.observers.clear()
        }
        try {
            streamingSessions.close()
        } catch (failure: Throwable) {
            if (isFatal(failure)) {
                fatalFailure = appendRuntimeFailure(fatalFailure, failure)
            }
        }
        try {
            clientProofWorkQueue?.close()
        } catch (failure: Throwable) {
            if (isFatal(failure)) {
                fatalFailure = appendRuntimeFailure(fatalFailure, failure)
            }
        }
        try {
            hostSecurityStore?.close()
        } catch (failure: Throwable) {
            if (isFatal(failure)) {
                fatalFailure = appendRuntimeFailure(fatalFailure, failure)
            }
        }
        fatalFailure?.let { throw it }
    }

    /**
     * Remove one actor session before publishing its sanitized terminal outcome.
     *
     * @param sessionId Process-local session identifier.
     * @param event Actor terminal event.
     */
    private fun completeFromActor(
        sessionId: String,
        event: PairingConnectionEvent,
    ) {
        val update =
            when (event) {
                is PairingConnectionEvent.Succeeded -> {
                    PairingSessionUpdate.Succeeded(event.recoveredExisting)
                }

                is PairingConnectionEvent.Failed -> {
                    PairingSessionUpdate.Failed(event.reason)
                }
            }
        val observers: List<PairingSessionListener>
        synchronized(this) {
            val session = sessions.remove(sessionId) ?: return
            session.actor = null
            session.invitation?.close()
            session.invitation = null
            observers = session.observers.values.toList()
            session.observers.clear()
            terminalResults[sessionId] = update
        }
        dispatch(observers, update)
    }

    /**
     * Convert a synchronous actor start rejection into a sanitized terminal failure.
     *
     * @param sessionId Process-local session identifier.
     */
    private fun failStart(sessionId: String) {
        val update = PairingSessionUpdate.Failed(PairingConnectionFailure.START_FAILED)
        val observers: List<PairingSessionListener>
        synchronized(this) {
            val session = sessions.remove(sessionId) ?: return
            session.actor = null
            session.invitation?.close()
            session.invitation = null
            observers = session.observers.values.toList()
            session.observers.clear()
            terminalResults[sessionId] = update
        }
        dispatch(observers, update)
    }

    /**
     * Remove and destroy a session whose actor constructor failed while the runtime lock is held.
     *
     * @param session Review session whose invitation ownership did not transfer.
     */
    private fun failConstructionLocked(session: Session) {
        sessions.remove(session.id)
        session.invitation?.close()
        session.invitation = null
        session.observers.clear()
        terminalResults[session.id] =
            PairingSessionUpdate.Failed(PairingConnectionFailure.START_FAILED)
    }

    /**
     * Submit one update without retaining exceptions or sensitive actor diagnostics.
     *
     * @param listener Observer.
     * @param update Sanitized update.
     */
    private fun dispatch(
        listener: PairingSessionListener,
        update: PairingSessionUpdate,
    ) {
        try {
            callbackExecutor.execute {
                try {
                    listener.onUpdate(update)
                } catch (failure: Throwable) {
                    if (isFatal(failure)) {
                        throw failure
                    }
                }
            }
        } catch (failure: Throwable) {
            if (isFatal(failure)) {
                throw failure
            }
        }
    }

    /**
     * Submit one update to an immutable observer snapshot.
     *
     * @param listeners Observer snapshot.
     * @param update Sanitized update.
     */
    private fun dispatch(
        listeners: List<PairingSessionListener>,
        update: PairingSessionUpdate,
    ) {
        for (listener in listeners) {
            dispatch(listener, update)
        }
    }

    /**
     * Allocate a non-sensitive, collision-resistant process-local session identifier.
     *
     * @return Identifier absent from active and terminal maps.
     */
    @Synchronized
    private fun newSessionId(): String {
        while (true) {
            val candidate = UUID.randomUUID().toString()
            if (!sessions.containsKey(candidate) && !terminalResults.containsKey(candidate)) {
                return candidate
            }
        }
    }

    companion object {
        /** Default maximum number of simultaneous review plus connecting sessions. */
        const val DEFAULT_MAXIMUM_SESSIONS: Int = 4

        /**
         * Create the sole production runtime owned by `ArtemisApplication`.
         *
         * @param context Application context owner.
         * @return Fully wired process-level security runtime.
         */
        @JvmStatic
        fun create(context: Context): QuicSecurityRuntime {
            val applicationContext = context.applicationContext ?: context
            val store = HostSecurityStore(applicationContext)
            val manager = ClientCredentialManager(applicationContext)
            val signer = ClientProofSigner(manager)
            val queue = ClientProofWorkQueue(signer)
            val persistence = AndroidPairingSecurityPersistence(store, manager)
            val pairingProofScheduler = ClientProofQueuePairingScheduler(queue)
            val streamingProofScheduler = ClientProofQueueScheduler(queue)
            val actorFactory =
                PairingSessionActorFactory {
                    routeHost,
                    invitation,
                    clientNameUtf8,
                    listener,
                    ->
                    val actor =
                        PairingQuicConnectionActor(
                            routeHost,
                            invitation,
                            clientNameUtf8,
                            persistence,
                            pairingProofScheduler,
                            listener,
                        )
                    object : PairingSessionActor {
                        override fun start(): Boolean = actor.start()

                        override fun close() {
                            actor.close()
                        }
                    }
                }
            val mainHandler = Handler(Looper.getMainLooper())
            val callbackExecutor =
                mainThreadCallbackExecutor(
                    { Looper.myLooper() == Looper.getMainLooper() },
                    { command -> mainHandler.post(command) },
                )
            val streamingActorFactory =
                StreamingSessionActorFactory {
                    routeHost,
                    port,
                    binding,
                    capabilityBits,
                    softwareVersionUtf8,
                    listener,
                    ->
                    val actor =
                        StreamingQuicConnectionActor(
                            routeHost,
                            port,
                            binding,
                            capabilityBits,
                            softwareVersionUtf8,
                            streamingProofScheduler,
                            listener,
                        )
                    object : StreamingSessionActor {
                        override fun start(): Boolean = actor.start()

                        override fun sendControlRequest(
                            messageType: Int,
                            payload: ByteArray,
                        ): Long? = actor.sendControlRequest(messageType, payload)

                        override fun sendPingResponse(
                            correlationId: Long,
                            token: ByteArray,
                        ): Boolean = actor.sendPingResponse(correlationId, token)

                        override fun finishControlStream(): Boolean =
                            actor.finishControlStream()

                        override fun closeForResourceLimit() {
                            actor.closeForResourceLimit()
                        }

                        override fun close() {
                            actor.close()
                        }
                    }
                }
            val streamingSessions =
                StreamingSessionRuntime(
                    HostSecurityBindingLookup { hostId ->
                        store.loadByHostId(hostId)
                    },
                    streamingActorFactory,
                    callbackExecutor,
                    DEFAULT_MAXIMUM_SESSIONS,
                )
            return QuicSecurityRuntime(
                store,
                manager,
                signer,
                queue,
                persistence,
                pairingProofScheduler,
                streamingProofScheduler,
                actorFactory,
                streamingSessions,
                callbackExecutor,
                DEFAULT_MAXIMUM_SESSIONS,
            )
        }

        /**
         * Construct a dependency-free runtime for lifecycle tests.
         *
         * @param actorFactory Test actor boundary.
         * @param callbackExecutor Deterministic callback executor.
         * @param maximumSessions Session bound.
         * @param hostSecurityBindingLookup Test durable binding lookup.
         * @param streamingActorFactory Test Streaming actor boundary.
         * @param maximumStreamingCallbackEvents Per-session Streaming callback-event budget.
         * @param maximumStreamingControlBytes Per-session Streaming Control payload budget.
         * @return Test runtime.
         */
        internal fun forTest(
            actorFactory: PairingSessionActorFactory,
            callbackExecutor: Executor = Executor { it.run() },
            maximumSessions: Int = DEFAULT_MAXIMUM_SESSIONS,
            hostSecurityBindingLookup: HostSecurityBindingLookup =
                HostSecurityBindingLookup {
                    null
                },
            streamingActorFactory: StreamingSessionActorFactory =
                StreamingSessionActorFactory {
                    _,
                    _,
                    _,
                    _,
                    _,
                    _,
                    ->
                    throw IllegalStateException("Streaming actor factory is unavailable")
                },
            maximumStreamingCallbackEvents: Int =
                StreamingSessionRuntime.DEFAULT_MAXIMUM_PENDING_CALLBACK_EVENTS,
            maximumStreamingControlBytes: Int =
                StreamingSessionRuntime.DEFAULT_MAXIMUM_PENDING_CONTROL_BYTES,
        ): QuicSecurityRuntime {
            val streamingSessions =
                StreamingSessionRuntime(
                    hostSecurityBindingLookup,
                    streamingActorFactory,
                    callbackExecutor,
                    maximumSessions,
                    maximumStreamingCallbackEvents,
                    maximumStreamingControlBytes,
                )
            return QuicSecurityRuntime(
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                actorFactory,
                streamingSessions,
                callbackExecutor,
                maximumSessions,
            )
        }

        /**
         * Render a 16-byte Host ID in canonical UUID spelling.
         *
         * @param hostId Exact Host ID.
         * @return Lowercase UUID text.
         */
        private fun formatHostId(hostId: ByteArray): String {
            ClientProofTranscript.requireLength(hostId, HOST_ID_BYTES, "hostId")
            val hex = hostId.joinToString("") { "%02x".format(LOCALE_ROOT, it.toInt() and 0xff) }
            return "${hex.substring(0, 8)}-${hex.substring(8, 12)}-" +
                "${hex.substring(12, 16)}-${hex.substring(16, 20)}-${hex.substring(20)}"
        }

        /**
         * Render the first 64 bits of a Host SPKI digest for confirmation UI.
         *
         * @param hostIdentity Exact Host identity digest.
         * @return Grouped lowercase short fingerprint.
         */
        private fun formatFingerprint(hostIdentity: ByteArray): String {
            ClientProofTranscript.requireLength(
                hostIdentity,
                HOST_IDENTITY_BYTES,
                "hostIdentity",
            )
            return hostIdentity
                .take(FINGERPRINT_BYTES)
                .joinToString(":") { "%02x".format(LOCALE_ROOT, it.toInt() and 0xff) }
        }

        private val LOCALE_ROOT = Locale.ROOT
        private const val MAXIMUM_SESSIONS = 32
        private const val MAXIMUM_OBSERVERS_PER_SESSION = 8
        private const val TERMINAL_RESULT_MULTIPLIER = 2
        private const val NO_OBSERVER = -1L
        private const val HOST_ID_BYTES = 16
        private const val HOST_IDENTITY_BYTES = 32
        private const val FINGERPRINT_BYTES = 8
    }
}

/**
 * Create an executor that runs inline on the main thread and otherwise posts to its Handler.
 *
 * <p>A Handler can reject work by returning `false` without throwing. Converting that result to
 * [RejectedExecutionException] lets bounded session mailboxes fail closed instead of retaining a
 * drain that was never scheduled.
 *
 * @param isMainThread Whether the calling thread is the target main thread.
 * @param post Submit one command to the target Handler.
 * @return Executor with explicit post-rejection semantics.
 */
internal fun mainThreadCallbackExecutor(
    isMainThread: () -> Boolean,
    post: (Runnable) -> Boolean,
): Executor =
    Executor { command ->
        if (isMainThread()) {
            command.run()
        } else if (!post(command)) {
            throw RejectedExecutionException("Main-thread callback Handler rejected work")
        }
    }

/**
 * Identify fatal failures that must not be converted to local start failures.
 *
 * @param failure Candidate failure.
 * @return Whether the runtime must rethrow it.
 */
private fun isFatal(failure: Throwable): Boolean = failure is VirtualMachineError || failure is ThreadDeath

/**
 * Retain one fatal runtime-close failure and attach any later failure.
 *
 * @param current Previously retained failure.
 * @param additional Newly observed failure.
 * @return Retained primary failure.
 */
private fun appendRuntimeFailure(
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
            // Failure aggregation must never interrupt remaining runtime cleanup.
        }
    }
    return current
}
