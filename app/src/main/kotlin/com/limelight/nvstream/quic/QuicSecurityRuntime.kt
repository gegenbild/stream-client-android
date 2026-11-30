package com.limelight.nvstream.quic

import androidx.preference.PreferenceManager
import android.content.Context
import android.os.Handler
import android.os.Looper
import com.limelight.BuildConfig
import com.limelight.nvstream.quic.input.DirectDisplayInputSubmitResult
import com.limelight.nvstream.quic.input.DirectDisplayKeyUpdate
import com.limelight.nvstream.quic.input.DirectDisplayPointerUpdate
import com.limelight.nvstream.quic.input.DirectDisplayTouchUpdate
import java.io.Closeable
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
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
 * @property port UDP port selected with [route].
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
     * @param routePort Selected QUIC UDP port.
     * @param authenticateExistingEndpoint Whether an existing binding must authenticate this
     * selected endpoint with pinned Pair-ALPN TLS before it may replace the routing cache.
     * @param invitation Secret-owning invitation.
     * @param clientNameUtf8 Canonical client display name.
     * @param listener Terminal actor result.
     * @return Unstarted actor owner.
     */
    fun create(
        routeHost: String,
        routePort: Int,
        authenticateExistingEndpoint: Boolean,
        invitation: PairingInvitation,
        clientNameUtf8: ByteArray,
        listener: PairingConnectionListener,
    ): PairingSessionActor
}

/**
 * Read-only durable endpoint directory used by the process runtime.
 */
internal interface PairedHostEndpointDirectory {
    /**
     * Load one endpoint by cryptographic Host ID.
     *
     * @param hostId Exact 16-byte Host ID.
     * @return Trusted endpoint, or `null` when the Host is not paired.
     */
    fun loadEndpoint(hostId: ByteArray): PairedHostEndpoint?

    /**
     * List a deterministic bounded prefix of paired endpoints.
     *
     * @param maximumResults Maximum result count.
     * @return At most [maximumResults] immutable endpoint values.
     */
    fun listEndpoints(maximumResults: Int): List<PairedHostEndpoint>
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
 * @param earlyTicketStore Process-memory-only single-use Streaming ticket store.
 * @param actorFactory Unstarted Pairing actor factory.
 * @param endpointDirectory Read-only trusted reconnect endpoint directory.
 * @param streamingSessions Runtime-owned Streaming actor lifecycle manager.
 * @param routeRaceSchedulerOwner Optional production Route timer owner closed after Streaming
 * actors.
 * @param routeReadyRecorderOwner Optional production durable history owner drained before its Host
 * store.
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
    private val earlyTicketStore: EarlyAdmissionTicketStore,
    private val actorFactory: PairingSessionActorFactory,
    private val endpointDirectory: PairedHostEndpointDirectory?,
    private val streamingSessions: StreamingSessionRuntime,
    private val routeRaceSchedulerOwner: Closeable?,
    private val routeReadyRecorderOwner: AsynchronousRouteReadyRecorder?,
    private val callbackExecutor: Executor,
    private val maximumSessions: Int,
) : Closeable {
    private class Session(
        val id: String,
        var invitation: PairingInvitation?,
        val hostId: String,
        val hostIdentityFingerprint: String,
        val invitationPort: Int,
        var selectedPort: Int,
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
                selectedPort,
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
     * Start one authenticated Streaming admission across a Paired Host's enabled Routes.
     *
     * <p>The caller supplies only the cryptographic Host ID. The runtime installs one Host
     * reservation before loading its current Route Set, then races a bounded authenticated subset
     * behind one Handle. The default capability set advertises the direct-display real-time input
     * and fixed low-latency Audio profiles used by the in-module streaming client; each remains
     * active only when the Host also advertises it.
     *
     * @param hostId Exact 16-byte cryptographic Host ID.
     * @param listener Ordered state and promoted control-data listener on the callback executor.
     * @return Typed start disposition containing a caller-closeable handle on success.
     * @throws IllegalArgumentException If [hostId] is not exactly 16 bytes.
     * @throws IllegalStateException If the process runtime is closed.
     */
    @JvmOverloads
    fun startStreamingSessionForPairedHost(
        hostId: ByteArray,
        listener: StreamingSessionListener = StreamingSessionListener {},
    ): StreamingSessionStartResult {
        check(!closed.get()) {
            "QUIC security runtime is closed"
        }
        ClientProofTranscript.requireLength(hostId, HOST_ID_BYTES, "hostId")
        val softwareVersion =
            "$STREAMING_SOFTWARE_NAME/${BuildConfig.VERSION_NAME}"
                .toByteArray(StandardCharsets.UTF_8)
        return try {
            streamingSessions.startPairedHost(
                hostId,
                DEFAULT_STREAMING_CAPABILITY_BITS,
                softwareVersion,
                listener,
            )
        } finally {
            Arrays.fill(softwareVersion, 0.toByte())
        }
    }

    /**
     * List a bounded deterministic prefix of paired Host reconnect endpoints.
     *
     * <p>Each endpoint contains only the Host ID and canonical routing data needed to construct a
     * [StreamingSessionRequest]. Security pins, Principal IDs, and Keystore aliases remain inside
     * the runtime.
     *
     * @param maximumResults Maximum number of endpoints to return.
     * @return Unmodifiable list containing at most [maximumResults] defensive endpoint values.
     * @throws IllegalArgumentException If [maximumResults] is outside the supported bound.
     * @throws IllegalStateException If the process runtime is closed.
     */
    @JvmOverloads
    fun listPairedHostEndpoints(maximumResults: Int = DEFAULT_MAXIMUM_PAIRED_HOST_RESULTS): List<PairedHostEndpoint> {
        check(!closed.get()) {
            "QUIC security runtime is closed"
        }
        require(maximumResults in 1..HostSecurityStore.MAXIMUM_ENDPOINT_RESULTS) {
            "maximumResults must be between 1 and " +
                HostSecurityStore.MAXIMUM_ENDPOINT_RESULTS
        }
        val endpoints = endpointDirectory?.listEndpoints(maximumResults).orEmpty()
        check(endpoints.size <= maximumResults) {
            "Paired Host endpoint directory exceeded its result bound"
        }
        val copied = endpoints.map { copyEndpoint(it) }
        val hostIds = copied.map { formatHostId(it.hostId) }
        check(hostIds.toSet().size == hostIds.size) {
            "Paired Host endpoint directory returned duplicate Host IDs"
        }
        return java.util.Collections.unmodifiableList(
            copied.sortedBy { formatHostId(it.hostId) },
        )
    }

    /**
     * List Paired Host identities independently from enabled reconnect endpoints.
     *
     * <p>A Host remains in this directory when it owns zero enabled Routes, allowing Route
     * management to repair connectivity without repeating pairing. Returned summaries contain no
     * pins, credentials, Principal IDs, authorization state, or mutable store references.
     *
     * @param maximumResults Maximum number of deterministic Host summaries to return.
     * @return Unmodifiable defensive Host summary list.
     * @throws IllegalArgumentException If [maximumResults] is outside the supported bound.
     * @throws IllegalStateException If the process runtime is closed.
     */
    @JvmOverloads
    fun listPairedHosts(maximumResults: Int = DEFAULT_MAXIMUM_PAIRED_HOST_RESULTS): List<PairedHostSummary> {
        check(!closed.get()) {
            "QUIC security runtime is closed"
        }
        require(maximumResults in 1..HostSecurityStore.MAXIMUM_ENDPOINT_RESULTS) {
            "maximumResults must be between 1 and " +
                HostSecurityStore.MAXIMUM_ENDPOINT_RESULTS
        }
        val summaries =
            hostSecurityStore?.listPairedHosts(maximumResults)
                ?: endpointDirectory
                    ?.listEndpoints(maximumResults)
                    .orEmpty()
                    .map { endpoint ->
                        PairedHostSummary(
                            endpoint.hostId,
                            routeCount = 1,
                            enabledRouteCount = 1,
                            routeHost = endpoint.routeHost,
                            quicPort = endpoint.quicPort,
                        )
                    }
        check(summaries.size <= maximumResults) {
            "Paired Host directory exceeded its result bound"
        }
        val copied = summaries.map(::copyHostSummary)
        val hostIds = copied.map { summary -> formatHostId(summary.hostId) }
        check(hostIds.toSet().size == hostIds.size) {
            "Paired Host directory returned duplicate Host IDs"
        }
        return java.util.Collections.unmodifiableList(
            copied.sortedBy { summary -> formatHostId(summary.hostId) },
        )
    }

    /**
     * Get one paired Host reconnect endpoint by cryptographic Host ID.
     *
     * @param hostId Exact 16-byte Host ID.
     * @return Defensive immutable endpoint, or `null` when the Host is not paired.
     * @throws IllegalStateException If the process runtime is closed.
     */
    fun getPairedHostEndpoint(hostId: ByteArray): PairedHostEndpoint? {
        check(!closed.get()) {
            "QUIC security runtime is closed"
        }
        ClientProofTranscript.requireLength(hostId, HOST_ID_BYTES, "hostId")
        return loadEndpointForHost(hostId)
    }

    /**
     * List every mutable Route owned by one exact Paired Host.
     *
     * <p>The returned values contain connection coordinates and Route history only. Host pins,
     * credentials, authorization state, and the mutable store remain runtime-owned.
     *
     * @param hostId Exact 16-byte cryptographic Host ID.
     * @return Immutable priority-ordered defensive Route snapshot.
     * @throws IllegalStateException If the runtime is closed or its Route store is unavailable.
     */
    fun listPairedHostRoutes(hostId: ByteArray): List<PairedHostRoute> {
        check(!closed.get()) {
            "QUIC security runtime is closed"
        }
        return withExactHostId(hostId) { exactHostId ->
            immutableOwnedRouteCopies(
                exactHostId,
                requireNotNull(hostSecurityStore) {
                    "Paired Host Route management is unavailable"
                }.loadRoutesByHostId(exactHostId),
            )
        }
    }

    /**
     * Append one manual Route without changing the owning Host security binding.
     *
     * @param hostId Exact 16-byte cryptographic Host ID.
     * @param routeHost Candidate DNS name or numeric IP address.
     * @param quicPort Route-specific UDP port.
     * @param enabled Whether connection orchestration may attempt this Route.
     * @param label Optional trimmed user-facing label.
     * @return Defensive immutable created or idempotently matched Route.
     */
    fun addPairedHostRoute(
        hostId: ByteArray,
        routeHost: String,
        quicPort: Int,
        enabled: Boolean,
        label: String?,
    ): PairedHostRoute {
        check(!closed.get()) {
            "QUIC security runtime is closed"
        }
        return withExactHostId(hostId) { exactHostId ->
            copyOwnedRoute(
                exactHostId,
                requireNotNull(hostSecurityStore) {
                    "Paired Host Route management is unavailable"
                }.addRoute(
                    exactHostId,
                    routeHost,
                    quicPort,
                    enabled,
                    label,
                    HostRouteSource.MANUAL,
                ),
            )
        }
    }

    /**
     * Update mutable coordinates and attempt state of one stable Route.
     *
     * <p>The exact Host ID and stable Route ID remain separate arguments and the durable store
     * rejects cross-Host ownership. READY history cannot be forged: changing the canonical locator
     * or port clears it and marks the coordinates manual, while label-only and enabled-only edits
     * preserve history and provenance. Priority and Host security state remain unchanged.
     *
     * @param hostId Exact 16-byte cryptographic Host ID.
     * @param routeId Stable installation-local Route ID.
     * @param expectedEditRevision Positive revision from the caller's authoritative snapshot.
     * @param routeHost Candidate DNS name or numeric IP address.
     * @param quicPort Route-specific UDP port.
     * @param enabled Whether connection orchestration may attempt this Route.
     * @param label Optional trimmed user-facing label.
     * @return Defensive immutable updated Route.
     * @throws HostSecurityStore.StaleRouteRevisionException If another edit committed first.
     */
    fun updatePairedHostRoute(
        hostId: ByteArray,
        routeId: Long,
        expectedEditRevision: Long,
        routeHost: String,
        quicPort: Int,
        enabled: Boolean,
        label: String?,
    ): PairedHostRoute {
        check(!closed.get()) {
            "QUIC security runtime is closed"
        }
        return withExactHostId(hostId) { exactHostId ->
            copyOwnedRoute(
                exactHostId,
                requireNotNull(hostSecurityStore) {
                    "Paired Host Route management is unavailable"
                }.updateRoute(
                    exactHostId,
                    routeId,
                    expectedEditRevision,
                    routeHost,
                    quicPort,
                    enabled,
                    label,
                ),
            ).also { route ->
                check(route.routeId == routeId) {
                    "Paired Host Route update changed its stable Route ID"
                }
            }
        }
    }

    /**
     * Atomically change only one Route's attempt state.
     *
     * @param hostId Exact 16-byte cryptographic Host ID.
     * @param routeId Stable installation-local Route ID.
     * @param expectedEditRevision Positive revision from the caller's authoritative snapshot.
     * @param enabled Whether connection orchestration may attempt this Route.
     * @return Defensive immutable updated or unchanged Route.
     * @throws HostSecurityStore.StaleRouteRevisionException If another edit committed first.
     */
    fun setPairedHostRouteEnabled(
        hostId: ByteArray,
        routeId: Long,
        expectedEditRevision: Long,
        enabled: Boolean,
    ): PairedHostRoute {
        check(!closed.get()) {
            "QUIC security runtime is closed"
        }
        return withExactHostId(hostId) { exactHostId ->
            copyOwnedRoute(
                exactHostId,
                requireNotNull(hostSecurityStore) {
                    "Paired Host Route management is unavailable"
                }.setRouteEnabled(
                    exactHostId,
                    routeId,
                    expectedEditRevision,
                    enabled,
                ),
            ).also { route ->
                check(route.routeId == routeId) {
                    "Paired Host Route status update changed its stable Route ID"
                }
            }
        }
    }

    /**
     * Replace the complete explicit Route priority order for one exact Paired Host.
     *
     * @param hostId Exact 16-byte cryptographic Host ID.
     * @param orderedRouteIds Every current Route ID exactly once, highest priority first.
     * @return Immutable priority-ordered defensive Route snapshot.
     */
    fun reorderPairedHostRoutes(
        hostId: ByteArray,
        orderedRouteIds: List<Long>,
    ): List<PairedHostRoute> {
        check(!closed.get()) {
            "QUIC security runtime is closed"
        }
        return withExactHostId(hostId) { exactHostId ->
            immutableOwnedRouteCopies(
                exactHostId,
                requireNotNull(hostSecurityStore) {
                    "Paired Host Route management is unavailable"
                }.reorderRoutes(exactHostId, orderedRouteIds.toList()),
            )
        }
    }

    /**
     * Delete one Route only when it belongs to the supplied Paired Host.
     *
     * @param hostId Exact 16-byte cryptographic Host ID.
     * @param routeId Stable installation-local Route ID.
     * @param expectedEditRevision Positive revision from the caller's authoritative snapshot.
     * @return Whether the authoritative store deleted the Route.
     * @throws HostSecurityStore.StaleRouteRevisionException If another edit committed first.
     */
    fun deletePairedHostRoute(
        hostId: ByteArray,
        routeId: Long,
        expectedEditRevision: Long,
    ): Boolean {
        check(!closed.get()) {
            "QUIC security runtime is closed"
        }
        return withExactHostId(hostId) { exactHostId ->
            requireNotNull(hostSecurityStore) {
                "Paired Host Route management is unavailable"
            }.deleteRoute(exactHostId, routeId, expectedEditRevision)
        }
    }

    /**
     * Parse and retain one external invitation without starting network I/O.
     *
     * <p>The complete URI is used only for strict parsing and is never retained. The returned
     * snapshot contains no token, fragment, invitation secret, or full URI. A caller-supplied
     * explicit route wins over a current invitation hint; the durable last-known endpoint is used
     * only when both are absent and is never updated by this review-only operation.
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
            val hostId = invitation.hostId
            val hostIdentity = invitation.hostIdentity
            try {
                val currentRoute =
                    PairingRouteResolver.resolve(
                        explicitRoute,
                        invitation.hostHint,
                        null,
                    )
                val pairedEndpoint =
                    if (currentRoute == null) {
                        loadEndpointForHost(hostId)
                    } else {
                        null
                    }
                val route =
                    currentRoute
                        ?: pairedEndpoint?.let {
                            PairingRoute(
                                PairingRouteResolver.validateHost(it.routeHost),
                                PairingRouteSource.PAIRED_ENDPOINT,
                            )
                        }
                val session =
                    Session(
                        newSessionId(),
                        invitation,
                        formatHostId(hostId),
                        formatFingerprint(hostIdentity),
                        invitation.port,
                        pairedEndpoint?.quicPort ?: invitation.port,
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
     * method. An explicit route or invitation hint captured at session creation has priority over
     * [manualRoute]. A nonblank manual route may replace only a paired fallback; an empty manual
     * value keeps that fallback. The URI authority is never consulted.
     *
     * @param sessionId Opaque process-local identifier.
     * @param manualRoute User-entered route required when no route exists, or optional replacement
     * for an invitation hint or stored paired fallback. A trusted explicit route is immutable.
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
                val manualOverride = manualRoute?.takeIf { it.isNotBlank() }
                val existingRoute = session.route
                val route =
                    when {
                        existingRoute == null -> {
                            PairingRouteResolver.resolve(null, null, manualOverride)
                                ?: throw IllegalArgumentException(
                                    "A manual pairing route is required",
                                )
                        }

                        (
                            existingRoute.source == PairingRouteSource.INVITATION_HINT ||
                                existingRoute.source == PairingRouteSource.PAIRED_ENDPOINT
                        ) &&
                            manualOverride != null -> {
                            PairingRouteResolver.resolve(null, null, manualOverride)
                                ?: throw IllegalStateException(
                                    "A nonblank manual route was not selected",
                                )
                        }

                        else -> {
                            existingRoute
                        }
                    }
                val selectedPort =
                    if (route.source == PairingRouteSource.PAIRED_ENDPOINT) {
                        session.selectedPort
                    } else {
                        session.invitationPort
                    }
                val invitation =
                    session.invitation
                        ?: throw IllegalStateException("Pairing invitation ownership was lost")
                actor =
                    try {
                        actorFactory.create(
                            route.host,
                            selectedPort,
                            route.source != PairingRouteSource.PAIRED_ENDPOINT,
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
                session.selectedPort = selectedPort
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
            routeRaceSchedulerOwner?.close()
        } catch (failure: Throwable) {
            if (isFatal(failure)) {
                fatalFailure = appendRuntimeFailure(fatalFailure, failure)
            }
        }
        var routeHistoryDrained = routeReadyRecorderOwner == null
        try {
            routeHistoryDrained = routeReadyRecorderOwner?.closeAndDrain() ?: true
        } catch (failure: Throwable) {
            routeHistoryDrained = false
            if (isFatal(failure)) {
                fatalFailure = appendRuntimeFailure(fatalFailure, failure)
            }
        }
        try {
            earlyTicketStore.close()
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
        if (routeHistoryDrained) {
            try {
                hostSecurityStore?.close()
            } catch (failure: Throwable) {
                if (isFatal(failure)) {
                    fatalFailure = appendRuntimeFailure(fatalFailure, failure)
                }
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

    /**
     * Load, revalidate, and copy an endpoint without trusting a directory to preserve its key.
     *
     * @param hostId Exact lookup key.
     * @return Independently owned endpoint, or `null`.
     */
    private fun loadEndpointForHost(hostId: ByteArray): PairedHostEndpoint? {
        val endpoint = endpointDirectory?.loadEndpoint(hostId) ?: return null
        val copy = copyEndpoint(endpoint)
        check(MessageDigest.isEqual(hostId, copy.hostId)) {
            "Paired Host endpoint directory returned a different Host ID"
        }
        return copy
    }

    companion object {
        /** Default maximum number of simultaneous review plus connecting sessions. */
        const val DEFAULT_MAXIMUM_SESSIONS: Int = 4

        /** Default upper bound for one paired Host endpoint directory query. */
        const val DEFAULT_MAXIMUM_PAIRED_HOST_RESULTS: Int = 64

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
            val earlyTicketStore = VolatileEarlyAdmissionTicketStore()
            val routeRaceScheduler = ScheduledRouteRaceScheduler()
            val routeReadyRecorder =
                AsynchronousRouteReadyRecorder(
                    writer =
                        {
                            hostId,
                            routeId,
                            coordinateGeneration,
                            routeHost,
                            quicPort,
                            readyAtEpochMillis,
                            ->
                            store.recordRouteReady(
                                hostId,
                                routeId,
                                coordinateGeneration,
                                routeHost,
                                quicPort,
                                readyAtEpochMillis,
                            )
                        },
                )
            val endpointDirectory =
                object : PairedHostEndpointDirectory {
                    override fun loadEndpoint(hostId: ByteArray): PairedHostEndpoint? = store.loadEndpointByHostId(hostId)

                    override fun listEndpoints(maximumResults: Int): List<PairedHostEndpoint> = store.listEndpoints(maximumResults)
                }
            val routeDirectory =
                object : PairedHostRouteDirectory {
                    override fun loadRoutes(hostId: ByteArray): List<PairedHostRoute> = store.loadRoutesByHostId(hostId)

                    override fun recordRouteReady(
                        hostId: ByteArray,
                        routeId: Long,
                        coordinateGeneration: Long,
                        routeHost: String,
                        quicPort: Int,
                        readyAtEpochMillis: Long,
                    ) {
                        routeReadyRecorder.record(
                            hostId,
                            routeId,
                            coordinateGeneration,
                            routeHost,
                            quicPort,
                            readyAtEpochMillis,
                        )
                    }
                }
            val actorFactory =
                PairingSessionActorFactory {
                    routeHost,
                    routePort,
                    authenticateExistingEndpoint,
                    invitation,
                    clientNameUtf8,
                    listener,
                    ->
                    val actor =
                        PairingQuicConnectionActor(
                            routeHost,
                            routePort,
                            authenticateExistingEndpoint,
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
                    earlyAdmissionPolicy,
                    listener,
                    ->
                    val preferences = PreferenceManager.getDefaultSharedPreferences(applicationContext)
                    val minor = if (preferences.getBoolean("checkbox_legacy_streaming_minor", false)) 1 else 2
                    val minorCapabilities =
                        if (minor == 1) capabilityBits and StreamingAdmissionResponse.CAPABILITY_MASK_V1 else capabilityBits
                    val actor =
                        StreamingQuicConnectionActor(
                            routeHost,
                            port,
                            binding,
                            minorCapabilities,
                            softwareVersionUtf8,
                            ClientProofQueueScheduler(queue, minor),
                            listener,
                            admissionCodec = NativeStreamingAdmissionCodec(minor),
                            authorizationUpdater =
                                ObservedAuthorizationUpdater {
                                    hostId,
                                    generation,
                                    acl,
                                    visibility,
                                    ->
                                    store.updateObservedAuthorization(
                                        hostId,
                                        generation,
                                        acl,
                                        visibility,
                                    )
                                },
                            earlyTicketStore =
                                if (minor == 2) {
                                    // Existing tickets were issued for exact Streaming minor 1.
                                    UnavailableEarlyAdmissionTicketStore
                                } else if (earlyAdmissionPolicy == StreamingEarlyAdmissionPolicy.ALLOW) {
                                    earlyTicketStore
                                } else {
                                    OneRttEarlyAdmissionTicketStore(earlyTicketStore)
                                },
                        )
                    object : StreamingSessionActor {
                        override fun start(): Boolean = actor.start()

                        override fun sendGetHostInfoRequest(): Long? = actor.sendGetHostInfoRequest()

                        override fun sendGetDisplayListRequest(): Long? = actor.sendGetDisplayListRequest()

                        override fun sendStartSessionRequest(request: StartSessionRequest): Long? = actor.sendStartSessionRequest(request)

                        override fun sendSessionReadyRequest(request: SessionReadyRequest): Long? = actor.sendSessionReadyRequest(request)

                        override fun prepareSessionReplacement(successor: StartSessionRequest): Long? =
                            actor.prepareSessionReplacement(successor)

                        override fun commitSessionReplacement(successor: SessionReadyRequest): Long? =
                            actor.commitSessionReplacement(successor)

                        override fun cancelSessionReplacement(): Long? = actor.cancelSessionReplacement()

                        override fun requestIdr(): Long? = actor.requestIdr()

                        override fun requestFreshIdr(): Long? = actor.requestFreshIdr()

                        override fun confirmVideoRecovery(frameId: Long): Boolean = actor.confirmVideoRecovery(frameId)

                        override fun sendDirectDisplayKey(update: DirectDisplayKeyUpdate): DirectDisplayInputSubmitResult =
                            actor.sendDirectDisplayKey(update)

                        override fun sendDirectDisplayPointer(update: DirectDisplayPointerUpdate): DirectDisplayInputSubmitResult =
                            actor.sendDirectDisplayPointer(update)

                        override fun sendDirectDisplayTouch(update: DirectDisplayTouchUpdate): DirectDisplayInputSubmitResult =
                            actor.sendDirectDisplayTouch(update)

                        override fun sendPingResponse(
                            correlationId: Long,
                            token: ByteArray,
                        ): Boolean = actor.sendPingResponse(correlationId, token)

                        override fun finishControlStream(): Boolean = actor.finishControlStream()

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
                    routeDirectory,
                    routeRaceScheduler,
                )
            return QuicSecurityRuntime(
                store,
                manager,
                signer,
                queue,
                persistence,
                pairingProofScheduler,
                streamingProofScheduler,
                earlyTicketStore,
                actorFactory,
                endpointDirectory,
                streamingSessions,
                routeRaceScheduler,
                routeReadyRecorder,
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
         * @param endpointDirectory Test trusted reconnect endpoint directory.
         * @param hostSecurityBindingLookup Test durable binding lookup.
         * @param streamingActorFactory Test Streaming actor boundary.
         * @param pairedHostRouteDirectory Test durable Route boundary.
         * @param routeRaceScheduler Deterministic stagger scheduler.
         * @param wallClockEpochMillis Test wall clock for authenticated READY observations.
         * @param earlyTicketStore Test volatile ticket store.
         * @param maximumStreamingCallbackEvents Per-session Streaming callback-event budget.
         * @param maximumStreamingControlBytes Per-session Streaming Control payload budget.
         * @return Test runtime.
         */
        internal fun forTest(
            actorFactory: PairingSessionActorFactory,
            callbackExecutor: Executor = Executor { it.run() },
            maximumSessions: Int = DEFAULT_MAXIMUM_SESSIONS,
            endpointDirectory: PairedHostEndpointDirectory? = null,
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
                    _,
                    ->
                    throw IllegalStateException("Streaming actor factory is unavailable")
                },
            pairedHostRouteDirectory: PairedHostRouteDirectory? = null,
            routeRaceScheduler: RouteRaceScheduler =
                RouteRaceScheduler { _, command ->
                    command()
                    Closeable {}
                },
            wallClockEpochMillis: () -> Long = System::currentTimeMillis,
            earlyTicketStore: EarlyAdmissionTicketStore =
                VolatileEarlyAdmissionTicketStore(),
            maximumStreamingCallbackEvents: Int =
                StreamingSessionRuntime.DEFAULT_MAXIMUM_PENDING_CALLBACK_EVENTS,
            maximumStreamingControlBytes: Int =
                StreamingSessionRuntime.DEFAULT_MAXIMUM_PENDING_CONTROL_BYTES,
        ): QuicSecurityRuntime {
            val streamingSessions =
                StreamingSessionRuntime(
                    bindingLookup = hostSecurityBindingLookup,
                    actorFactory = streamingActorFactory,
                    callbackExecutor = callbackExecutor,
                    maximumSessions = maximumSessions,
                    routeDirectory = pairedHostRouteDirectory,
                    routeRaceScheduler = routeRaceScheduler,
                    wallClockEpochMillis = wallClockEpochMillis,
                    maximumPendingCallbackEvents = maximumStreamingCallbackEvents,
                    maximumPendingControlBytes = maximumStreamingControlBytes,
                )
            return QuicSecurityRuntime(
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                earlyTicketStore,
                actorFactory,
                endpointDirectory,
                streamingSessions,
                null,
                null,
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
         * Revalidate and defensively copy one endpoint across the public runtime boundary.
         *
         * @param endpoint Directory-owned endpoint.
         * @return Independently owned endpoint.
         */
        private fun copyEndpoint(endpoint: PairedHostEndpoint): PairedHostEndpoint =
            PairedHostEndpoint(
                endpoint.hostId,
                endpoint.routeHost,
                endpoint.quicPort,
            )

        /**
         * Revalidate and defensively copy one non-secret Host directory summary.
         *
         * @param summary Directory-owned summary.
         * @return Independently owned immutable summary.
         */
        private fun copyHostSummary(summary: PairedHostSummary): PairedHostSummary =
            PairedHostSummary(
                summary.hostId,
                summary.routeCount,
                summary.enabledRouteCount,
                summary.routeHost,
                summary.quicPort,
            )

        /**
         * Revalidate ownership and defensively copy one Route across the public runtime boundary.
         *
         * @param hostId Exact expected Route owner.
         * @param route Store-owned immutable Route.
         * @return Independently owned immutable Route.
         */
        private fun copyOwnedRoute(
            hostId: ByteArray,
            route: PairedHostRoute,
        ): PairedHostRoute {
            val owner = route.hostId
            try {
                check(MessageDigest.isEqual(hostId, owner)) {
                    "Paired Host Route store returned a Route owned by another Host"
                }
                return PairedHostRoute(
                    owner,
                    route.routeId,
                    route.routeHost,
                    route.quicPort,
                    route.enabled,
                    route.priority,
                    route.label,
                    route.source,
                    route.lastReadyAtEpochMillis,
                    route.readySequence,
                    route.coordinateGeneration,
                    route.editRevision,
                )
            } finally {
                Arrays.fill(owner, 0.toByte())
            }
        }

        /**
         * Copy and bound one complete Route Set across the public runtime boundary.
         *
         * @param hostId Exact expected Route owner.
         * @param routes Store-owned Route snapshot.
         * @return Unmodifiable defensive Route list.
         */
        private fun immutableOwnedRouteCopies(
            hostId: ByteArray,
            routes: List<PairedHostRoute>,
        ): List<PairedHostRoute> {
            check(routes.size <= HostSecurityStore.MAXIMUM_ROUTES_PER_HOST) {
                "Paired Host Route store exceeded the fixed Route Set bound"
            }
            val copied = routes.map { route -> copyOwnedRoute(hostId, route) }
            check(copied.map(PairedHostRoute::routeId).toSet().size == copied.size) {
                "Paired Host Route store returned duplicate stable Route IDs"
            }
            return java.util.Collections.unmodifiableList(copied)
        }

        /**
         * Validate and defensively isolate caller-owned Host ID bytes for one store operation.
         *
         * @param hostId Caller-owned exact Host ID.
         * @param block Store operation receiving an isolated copy.
         * @return Store operation result.
         */
        private fun <T> withExactHostId(
            hostId: ByteArray,
            block: (ByteArray) -> T,
        ): T {
            ClientProofTranscript.requireLength(hostId, HOST_ID_BYTES, "hostId")
            val exactHostId = hostId.clone()
            return try {
                block(exactHostId)
            } finally {
                Arrays.fill(exactHostId, 0.toByte())
            }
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
        private const val DEFAULT_STREAMING_CAPABILITY_BITS =
            StreamingAdmissionResponse.CAPABILITY_REALTIME_INPUT_DATAGRAM or
                StreamingAdmissionResponse.CAPABILITY_AUDIO_DATAGRAM or
                StreamingAdmissionResponse.CAPABILITY_MIC_DATAGRAM or
                StreamingAdmissionResponse.CAPABILITY_PHYSICAL_KEYBOARD or
                StreamingAdmissionResponse.CAPABILITY_POINTER_SCROLL or
                StreamingAdmissionResponse.CAPABILITY_POINTER_INPUT or
                StreamingAdmissionResponse.CAPABILITY_VIDEO_RS_FEC or
                StreamingAdmissionResponse.CAPABILITY_FRAME_SCOPED_VIDEO_SHARDS
        private const val STREAMING_SOFTWARE_NAME = "Artemis"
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
