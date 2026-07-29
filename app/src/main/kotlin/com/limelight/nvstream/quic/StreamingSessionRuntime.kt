package com.limelight.nvstream.quic

import java.io.Closeable
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Arrays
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
        require(capabilityBits and CAPABILITY_MASK.inv() == 0L) {
            "capabilityBits contains undefined protocol-v1 bits"
        }
        requireCanonicalSoftwareVersion(retainedSoftwareVersion)
    }

    private companion object {
        const val HOST_ID_BYTES = 16
        const val MINIMUM_PORT = 1
        const val MAXIMUM_PORT = 65_535
        const val CAPABILITY_MASK = 0x3fL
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

    /** The caller or process runtime closed the actor. */
    CLOSED,
}

/**
 * Sanitized read-only state for one Streaming session handle.
 *
 * @property hostId Canonical Host UUID text.
 * @property state Current lifecycle state.
 * @property generation Transport generation after the actor publishes an event, otherwise `null`.
 * @property response Validated admission response only while [state] is [StreamingSessionState.READY].
 * @property failure Stable terminal category only while [state] is [StreamingSessionState.FAILED].
 */
class StreamingSessionSnapshot internal constructor(
    val hostId: String,
    val state: StreamingSessionState,
    val generation: Long?,
    val response: StreamingAdmissionResponse?,
    val failure: StreamingConnectionFailure?,
)

/**
 * Receives sanitized Streaming state changes on the security runtime's callback executor.
 */
fun interface StreamingSessionListener {
    /**
     * Observe one immutable state snapshot.
     *
     * @param snapshot Current non-sensitive session state.
     */
    fun onStateChanged(snapshot: StreamingSessionSnapshot)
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
     * @param listener Ready or terminal actor event.
     * @return Unstarted actor owner.
     */
    fun create(
        routeHost: String,
        port: Int,
        binding: HostSecurityBinding,
        capabilityBits: Long,
        softwareVersionUtf8: ByteArray,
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
 * @param callbackExecutor Sanitized state callback executor.
 * @param maximumSessions Maximum simultaneous starting, ready, or closing sessions.
 */
internal class StreamingSessionRuntime(
    private val bindingLookup: HostSecurityBindingLookup,
    private val actorFactory: StreamingSessionActorFactory,
    private val callbackExecutor: Executor,
    private val maximumSessions: Int,
) : Closeable {
    private class Session(
        val key: String,
        val listener: StreamingSessionListener,
    ) {
        @Volatile
        var snapshot =
            StreamingSessionSnapshot(
                key,
                StreamingSessionState.STARTING,
                null,
                null,
                null,
            )
        var actor: StreamingSessionActor? = null
    }

    private inner class Handle(
        private val session: Session,
    ) : StreamingSessionHandle {
        override val snapshot: StreamingSessionSnapshot
            get() = session.snapshot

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
    }

    /**
     * Load the Host binding, create one actor, and transfer it to runtime ownership.
     *
     * @param request Validated immutable connection request.
     * @param listener Sanitized state listener.
     * @return Typed start disposition.
     */
    fun start(
        request: StreamingSessionRequest,
        listener: StreamingSessionListener,
    ): StreamingSessionStartResult {
        check(!closed.get()) {
            "Streaming session runtime is closed"
        }
        val hostId = request.hostId
        val key = formatHostId(hostId)
        val session = Session(key, listener)
        synchronized(this) {
            check(!closed.get()) {
                "Streaming session runtime is closed"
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

        val softwareVersion = request.softwareVersionUtf8
        val actor =
            try {
                actorFactory.create(
                    request.routeHost,
                    request.port,
                    binding,
                    request.capabilityBits,
                    softwareVersion,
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
            } finally {
                Arrays.fill(softwareVersion, 0.toByte())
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

        dispatch(listener, session.snapshot)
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
            dispatch(session.listener, session.snapshot)
        }
        fatalFailure?.let { throw it }
    }

    /**
     * Apply one actor event only while this exact session remains runtime-owned.
     *
     * @param session Session captured by the actor listener.
     * @param event Ready or failed actor event.
     */
    private fun completeFromActor(
        session: Session,
        event: StreamingConnectionEvent,
    ) {
        val snapshot: StreamingSessionSnapshot
        synchronized(this) {
            if (sessions[session.key] !== session ||
                session.snapshot.state == StreamingSessionState.CLOSED ||
                session.snapshot.state == StreamingSessionState.FAILED
            ) {
                return
            }
            snapshot =
                when (event) {
                    is StreamingConnectionEvent.Ready ->
                        StreamingSessionSnapshot(
                            session.key,
                            StreamingSessionState.READY,
                            event.generation,
                            event.response,
                            null,
                        )

                    is StreamingConnectionEvent.Failed ->
                        StreamingSessionSnapshot(
                            session.key,
                            StreamingSessionState.FAILED,
                            event.generation,
                            null,
                            event.reason,
                        )
                }
            session.snapshot = snapshot
            if (event is StreamingConnectionEvent.Failed) {
                session.actor = null
                sessions.remove(session.key)
            }
        }
        dispatch(session.listener, snapshot)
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
        dispatch(session.listener, snapshot)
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
        dispatch(session.listener, snapshot)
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
     * Submit one sanitized callback without trusting application listener code.
     *
     * @param listener Observer.
     * @param snapshot Immutable state.
     */
    private fun dispatch(
        listener: StreamingSessionListener,
        snapshot: StreamingSessionSnapshot,
    ) {
        try {
            callbackExecutor.execute {
                try {
                    listener.onStateChanged(snapshot)
                } catch (failure: Throwable) {
                    if (isStreamingFatal(failure)) {
                        throw failure
                    }
                }
            }
        } catch (failure: Throwable) {
            if (isStreamingFatal(failure)) {
                throw failure
            }
        }
    }

    private companion object {
        const val MAXIMUM_SESSIONS = 32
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
private fun isStreamingFatal(failure: Throwable): Boolean =
    failure is VirtualMachineError || failure is ThreadDeath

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
