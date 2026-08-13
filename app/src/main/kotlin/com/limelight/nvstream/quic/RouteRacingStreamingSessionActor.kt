package com.limelight.nvstream.quic

import com.limelight.nvstream.quic.input.DirectDisplayInputSubmitResult
import com.limelight.nvstream.quic.input.DirectDisplayKeyUpdate
import com.limelight.nvstream.quic.input.DirectDisplayPointerUpdate
import com.limelight.nvstream.quic.input.DirectDisplayTouchUpdate
import java.io.Closeable
import java.util.ArrayDeque
import java.util.Arrays
import java.util.LinkedHashMap
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Early Admission policy for one concrete Streaming Route Attempt.
 */
internal enum class StreamingEarlyAdmissionPolicy {
    /** This exact preferred attempt may atomically consume the Host's current one-use ticket. */
    ALLOW,

    /** This attempt must complete a regular one-RTT TLS handshake and Client Proof. */
    REQUIRE_ONE_RTT,
}

/**
 * Cancelable monotonic timer boundary for opening the second Route Attempt slot.
 */
internal fun interface RouteRaceScheduler {
    /**
     * Schedule [command] after [delayMillis].
     *
     * @param delayMillis Nonnegative monotonic delay.
     * @param command Work to run at most once unless canceled first.
     * @return Idempotent cancellation owner.
     */
    fun schedule(
        delayMillis: Long,
        command: () -> Unit,
    ): Closeable
}

/**
 * Process-owned single-thread scheduler for bounded Streaming Route races.
 */
internal class ScheduledRouteRaceScheduler :
    RouteRaceScheduler,
    Closeable {
    private val executor: ScheduledExecutorService =
        Executors.newSingleThreadScheduledExecutor(
            ThreadFactory { command ->
                Thread(command, "Artemis-Route-Race").apply {
                    isDaemon = true
                }
            },
        )

    override fun schedule(
        delayMillis: Long,
        command: () -> Unit,
    ): Closeable {
        require(delayMillis >= 0) { "delayMillis must be nonnegative" }
        val future = executor.schedule(command, delayMillis, TimeUnit.MILLISECONDS)
        return Closeable { future.cancel(false) }
    }

    /** Stop pending timers and reject later scheduling. */
    override fun close() {
        executor.shutdownNow()
        var interrupted = false
        try {
            if (!executor.awaitTermination(SCHEDULER_CLOSE_TIMEOUT_MILLIS, TimeUnit.MILLISECONDS)) {
                executor.shutdownNow()
            }
        } catch (_: InterruptedException) {
            interrupted = true
            executor.shutdownNow()
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt()
            }
        }
    }

    private companion object {
        const val SCHEDULER_CLOSE_TIMEOUT_MILLIS = 1_000L
    }
}

/**
 * One independently owned durable Route READY write.
 *
 * <p>The task claims either execution or discard exactly once. Both paths clear the private Host
 * ID copy, including ordinary writer failure and forced executor queue cleanup.
 *
 * @param retainedHostId Independently owned exact Host ID transferred to and cleared by this task.
 * @param routeId Stable local Route ID.
 * @param coordinateGeneration Positive coordinate generation captured by the Route Attempt.
 * @param routeHost Exact canonical locator used by the authenticated attempt.
 * @param quicPort UDP port used by the authenticated attempt.
 * @param readyAtEpochMillis Nonnegative wall-clock observation time.
 * @param writer Synchronous durable writer invoked only on the history thread.
 */
internal class RouteReadyWriteTask(
    private val retainedHostId: ByteArray,
    private val routeId: Long,
    private val coordinateGeneration: Long,
    private val routeHost: String,
    private val quicPort: Int,
    private val readyAtEpochMillis: Long,
    private val writer: (ByteArray, Long, Long, String, Int, Long) -> Unit,
) : Runnable {
    private val claimed = AtomicBoolean(false)

    /** Execute the durable write at most once and always clear the private Host ID. */
    override fun run() {
        if (!claimed.compareAndSet(false, true)) {
            return
        }
        try {
            writer(
                retainedHostId,
                routeId,
                coordinateGeneration,
                routeHost,
                quicPort,
                readyAtEpochMillis,
            )
        } catch (failure: Throwable) {
            if (isRouteRaceFatal(failure)) {
                throw failure
            }
        } finally {
            Arrays.fill(retainedHostId, 0.toByte())
        }
    }

    /**
     * Discard an unstarted write and clear its private Host ID.
     *
     * <p>A concurrent [run] claim wins safely and remains responsible for final cleanup.
     */
    fun discard() {
        if (claimed.compareAndSet(false, true)) {
            Arrays.fill(retainedHostId, 0.toByte())
        }
    }
}

/**
 * Independent nonblocking durable Route READY writer for the actor callback boundary.
 *
 * <p>[record] clones its lookup key into a bounded, process-owned single-thread executor. SQLite
 * can therefore block neither the winner actor's ordered Control and Media callbacks nor the
 * separate 150 ms Route race timer. Ordinary admission and writer failures lose only the Route
 * preference optimization.
 *
 * <p>[closeAndDrain] first stops admission and gracefully drains every accepted write. After its
 * bounded grace period it interrupts the running writer, discards and clears queued writes, and
 * waits for a second bounded termination period. A `false` result means a writer ignored
 * interruption; its dependent Host store must remain open until process death rather than being
 * closed concurrently beneath that writer.
 *
 * @param writer Synchronous durable writer invoked only on the history thread.
 * @param gracefulDrainTimeoutMillis Maximum graceful drain wait in milliseconds.
 * @param forcedTerminationTimeoutMillis Maximum post-interruption termination wait in
 * milliseconds.
 * @param maximumQueuedWrites Maximum accepted writes waiting behind the active writer.
 */
internal class AsynchronousRouteReadyRecorder(
    private val writer: (ByteArray, Long, Long, String, Int, Long) -> Unit,
    private val gracefulDrainTimeoutMillis: Long = DEFAULT_GRACEFUL_DRAIN_TIMEOUT_MILLIS,
    private val forcedTerminationTimeoutMillis: Long = DEFAULT_FORCED_TERMINATION_TIMEOUT_MILLIS,
    maximumQueuedWrites: Int = DEFAULT_MAXIMUM_QUEUED_WRITES,
) : Closeable {
    private val executor: ThreadPoolExecutor

    @Volatile
    private var closeResult: Boolean? = null

    init {
        require(gracefulDrainTimeoutMillis >= 0) {
            "gracefulDrainTimeoutMillis must be nonnegative"
        }
        require(forcedTerminationTimeoutMillis >= 0) {
            "forcedTerminationTimeoutMillis must be nonnegative"
        }
        require(maximumQueuedWrites > 0) { "maximumQueuedWrites must be positive" }
        executor =
            ThreadPoolExecutor(
                1,
                1,
                0,
                TimeUnit.MILLISECONDS,
                ArrayBlockingQueue(maximumQueuedWrites),
                ThreadFactory { command ->
                    Thread(command, "Artemis-Route-History").apply {
                        isDaemon = true
                    }
                },
                ThreadPoolExecutor.AbortPolicy(),
            )
    }

    /**
     * Queue one authenticated READY observation without retaining the caller's [hostId].
     *
     * @param hostId Exact 16-byte Host ID.
     * @param routeId Stable local Route ID.
     * @param coordinateGeneration Positive generation captured by the Route Attempt.
     * @param routeHost Exact canonical locator used by the authenticated attempt.
     * @param quicPort UDP port used by the authenticated attempt.
     * @param readyAtEpochMillis Nonnegative wall-clock time.
     */
    fun record(
        hostId: ByteArray,
        routeId: Long,
        coordinateGeneration: Long,
        routeHost: String,
        quicPort: Int,
        readyAtEpochMillis: Long,
    ) {
        ClientProofTranscript.requireLength(hostId, 16, "hostId")
        require(routeId > 0) { "routeId must be positive" }
        require(coordinateGeneration > 0) { "coordinateGeneration must be positive" }
        val canonicalRouteHost = HostRouteLocator.parse(routeHost).value
        require(canonicalRouteHost == routeHost) { "routeHost must be canonical" }
        require(quicPort in 1..65_535) { "quicPort must be between 1 and 65535" }
        require(readyAtEpochMillis >= 0) { "readyAtEpochMillis must be nonnegative" }
        val task =
            RouteReadyWriteTask(
                hostId.clone(),
                routeId,
                coordinateGeneration,
                canonicalRouteHost,
                quicPort,
                readyAtEpochMillis,
                writer,
            )
        try {
            executor.execute(task)
        } catch (failure: Throwable) {
            task.discard()
            if (isRouteRaceFatal(failure)) {
                throw failure
            }
        }
    }

    /**
     * Stop accepting writes and drain or explicitly discard every accepted task.
     *
     * @return `true` only when no writer can still access its dependent Host store.
     */
    @Synchronized
    fun closeAndDrain(): Boolean {
        closeResult?.let { return it }
        executor.shutdown()
        var interrupted = false
        var terminated = false
        try {
            terminated =
                executor.awaitTermination(
                    gracefulDrainTimeoutMillis,
                    TimeUnit.MILLISECONDS,
                )
        } catch (_: InterruptedException) {
            interrupted = true
        }
        if (!terminated) {
            for (task in executor.shutdownNow()) {
                (task as? RouteReadyWriteTask)?.discard()
            }
            try {
                terminated =
                    executor.awaitTermination(
                        forcedTerminationTimeoutMillis,
                        TimeUnit.MILLISECONDS,
                    )
            } catch (_: InterruptedException) {
                interrupted = true
            }
        }
        val result = terminated || executor.isTerminated
        closeResult = result
        if (interrupted) {
            Thread.currentThread().interrupt()
        }
        return result
    }

    /** Stop this writer, ignoring whether a pathological active write terminated in time. */
    override fun close() {
        closeAndDrain()
    }

    private companion object {
        const val DEFAULT_GRACEFUL_DRAIN_TIMEOUT_MILLIS = 2_000L
        const val DEFAULT_FORCED_TERMINATION_TIMEOUT_MILLIS = 500L
        const val DEFAULT_MAXIMUM_QUEUED_WRITES = 64
    }
}

/**
 * Durable Route boundary used only after a Host-ID reservation has been installed.
 */
internal interface PairedHostRouteDirectory {
    /**
     * Load the complete bounded Route Set for [hostId].
     *
     * @param hostId Exact 16-byte Host ID. The implementation must not retain this array.
     * @return Immutable Route values; orchestration independently filters and validates them.
     */
    fun loadRoutes(hostId: ByteArray): List<PairedHostRoute>

    /**
     * Record one fully authenticated READY observation only if the durable Route still has the
     * exact coordinates attempted by the winner.
     *
     * @param hostId Exact 16-byte Host ID. The implementation must not retain this array.
     * @param routeId Stable local Route ID.
     * @param coordinateGeneration Positive generation captured by the Route Attempt.
     * @param routeHost Exact canonical locator used by the authenticated attempt.
     * @param quicPort UDP port used by the authenticated attempt.
     * @param readyAtEpochMillis Nonnegative wall-clock observation time.
     */
    fun recordRouteReady(
        hostId: ByteArray,
        routeId: Long,
        coordinateGeneration: Long,
        routeHost: String,
        quicPort: Int,
        readyAtEpochMillis: Long,
    )
}

/**
 * Happy-Eyeballs-style owner for one Paired Host's authenticated Streaming Route Attempts.
 *
 * <p>The preferred Route starts immediately. A second concurrent slot opens after 150 ms, while
 * terminal failures refill every already-open slot immediately. At most two lower-level actors
 * exist concurrently. The first actor to publish authenticated READY becomes the sole winner;
 * loser callbacks can never replace it, and every post-READY API and event is pinned to that
 * winner. Only the initially preferred attempt may consume Early Admission state. A fully
 * authenticated lower-level fallback may still replace a Host-tuple ticket before outer winner
 * selection; that replacement never grants session authority.
 *
 * @param routes Complete bounded Route Set; disabled values are validated but never attempted.
 * @param binding Exact durable Host security binding shared by every Route Attempt.
 * @param capabilityBits Defined Client capability bits.
 * @param softwareVersionUtf8 Canonical Client software-version bytes retained until terminal.
 * @param actorFactory Lower-level unstarted actor factory.
 * @param scheduler Monotonic stagger scheduler.
 * @param readyRecorder Best-effort durable READY observation callback.
 * @param wallClockEpochMillis Injectable nonnegative wall clock.
 * @param listener Sole upper-layer Streaming event listener.
 */
internal class RouteRacingStreamingSessionActor(
    routes: List<PairedHostRoute>,
    private val binding: HostSecurityBinding,
    capabilityBits: Long,
    softwareVersionUtf8: ByteArray,
    private val actorFactory: StreamingSessionActorFactory,
    private val scheduler: RouteRaceScheduler,
    private val readyRecorder: (ByteArray, Long, Long, String, Int, Long) -> Unit,
    private val wallClockEpochMillis: () -> Long,
    private val listener: StreamingConnectionListener,
) : StreamingSessionActor {
    private enum class State {
        NEW,
        RACING,
        READY,
        TERMINAL,
    }

    private class Attempt(
        val route: PairedHostRoute,
        val preferred: Boolean,
    ) {
        var actor: StreamingSessionActor? = null
    }

    private val orderedRoutes =
        ArrayDeque(validateAndOrderRoutes(routes, binding, capabilityBits, softwareVersionUtf8))
    private val preferredRouteId = orderedRoutes.firstOrNull()?.routeId
    private val retainedHostId = binding.hostId
    private val retainedSoftwareVersion = softwareVersionUtf8.clone()
    private val retainedCapabilityBits = capabilityBits
    private val active = LinkedHashMap<Long, Attempt>()
    private var state = State.NEW
    private var winner: Attempt? = null
    private var launchingAttempts = 0
    private var secondSlotOpen = false
    private var staggerArmed = false
    private var staggerCancellation: Closeable? = null
    private var lastTerminalEvent: StreamingConnectionEvent? = null
    private var anyStartAccepted = false

    /** Start the preferred Route and arm the fixed fallback stagger. */
    override fun start(): Boolean {
        synchronized(this) {
            if (state != State.NEW) {
                return false
            }
            state = State.RACING
        }
        launchAvailableAttempts()
        armStaggerIfNeeded()
        return synchronized(this) {
            anyStartAccepted && state != State.TERMINAL
        }
    }

    override fun sendGetHostInfoRequest(): Long? = winnerActor()?.sendGetHostInfoRequest()

    override fun sendGetDisplayListRequest(): Long? = winnerActor()?.sendGetDisplayListRequest()

    override fun sendStartSessionRequest(request: StartSessionRequest): Long? = winnerActor()?.sendStartSessionRequest(request)

    override fun sendSessionReadyRequest(request: SessionReadyRequest): Long? = winnerActor()?.sendSessionReadyRequest(request)

    override fun prepareSessionReplacement(successor: StartSessionRequest): Long? = winnerActor()?.prepareSessionReplacement(successor)

    override fun commitSessionReplacement(successor: SessionReadyRequest): Long? = winnerActor()?.commitSessionReplacement(successor)

    override fun cancelSessionReplacement(): Long? = winnerActor()?.cancelSessionReplacement()

    override fun requestIdr(): Long? = winnerActor()?.requestIdr()

    override fun requestFreshIdr(): Long? = winnerActor()?.requestFreshIdr()

    override fun confirmVideoRecovery(frameId: Long): Boolean = winnerActor()?.confirmVideoRecovery(frameId) ?: false

    override fun sendDirectDisplayKey(update: DirectDisplayKeyUpdate): DirectDisplayInputSubmitResult =
        winnerActor()?.sendDirectDisplayKey(update)
            ?: DirectDisplayInputSubmitResult.NOT_READY

    override fun sendDirectDisplayPointer(update: DirectDisplayPointerUpdate): DirectDisplayInputSubmitResult =
        winnerActor()?.sendDirectDisplayPointer(update)
            ?: DirectDisplayInputSubmitResult.NOT_READY

    override fun sendDirectDisplayTouch(update: DirectDisplayTouchUpdate): DirectDisplayInputSubmitResult =
        winnerActor()?.sendDirectDisplayTouch(update)
            ?: DirectDisplayInputSubmitResult.NOT_READY

    override fun sendPingResponse(
        correlationId: Long,
        token: ByteArray,
    ): Boolean = winnerActor()?.sendPingResponse(correlationId, token) ?: false

    override fun finishControlStream(): Boolean = winnerActor()?.finishControlStream() ?: false

    override fun closeForResourceLimit() {
        val actor = winnerActor()
        if (actor != null) {
            actor.closeForResourceLimit()
        } else {
            close()
        }
    }

    /** Cancel every unselected Route Attempt and destroy retained request data. */
    override fun close() {
        val actors: List<StreamingSessionActor>
        val cancellation: Closeable?
        synchronized(this) {
            if (state == State.TERMINAL) {
                return
            }
            state = State.TERMINAL
            winner = null
            cancellation = staggerCancellation
            staggerArmed = false
            staggerCancellation = null
            actors = active.values.mapNotNull { it.actor }
            active.clear()
            orderedRoutes.clear()
            Arrays.fill(retainedSoftwareVersion, 0.toByte())
            Arrays.fill(retainedHostId, 0.toByte())
        }
        closeQuietly(cancellation)
        actors.forEach(::closeActorQuietly)
    }

    /** Arm the second slot only while at least one unstarted Route remains. */
    private fun armStaggerIfNeeded() {
        val reserved =
            synchronized(this) {
                if (state == State.RACING && orderedRoutes.isNotEmpty() && !secondSlotOpen &&
                    !staggerArmed
                ) {
                    staggerArmed = true
                    true
                } else {
                    false
                }
            }
        if (!reserved) {
            return
        }
        val cancellation =
            try {
                scheduler.schedule(ROUTE_STAGGER_MILLIS) {
                    synchronized(this) {
                        if (state != State.RACING || secondSlotOpen) {
                            return@schedule
                        }
                        secondSlotOpen = true
                        staggerArmed = false
                        staggerCancellation = null
                    }
                    launchAvailableAttempts()
                }
            } catch (failure: Throwable) {
                if (isRouteRaceFatal(failure)) {
                    throw failure
                }
                synchronized(this) {
                    if (state == State.RACING) {
                        secondSlotOpen = true
                    }
                    staggerArmed = false
                }
                launchAvailableAttempts()
                return
            }
        val cancelImmediately =
            synchronized(this) {
                if (state == State.RACING && !secondSlotOpen && staggerArmed) {
                    staggerCancellation = cancellation
                    false
                } else {
                    true
                }
            }
        if (cancelImmediately) {
            closeQuietly(cancellation)
        }
    }

    /** Fill every currently open slot without holding the race lock across actor calls. */
    private fun launchAvailableAttempts() {
        while (true) {
            val attempt = reserveNextAttempt() ?: return
            launchAttempt(attempt)
        }
    }

    /** Reserve one Route and one concurrency slot. */
    private fun reserveNextAttempt(): Attempt? =
        synchronized(this) {
            if (state != State.RACING || winner != null) {
                return@synchronized null
            }
            val limit = if (secondSlotOpen) MAXIMUM_CONCURRENT_ATTEMPTS else 1
            if (active.size + launchingAttempts >= limit || orderedRoutes.isEmpty()) {
                return@synchronized null
            }
            val route = orderedRoutes.removeFirst()
            launchingAttempts += 1
            Attempt(route, preferred = route.routeId == preferredRouteId)
        }

    /** Construct, register, and start one lower-level actor. */
    private fun launchAttempt(attempt: Attempt) {
        val softwareVersion = retainedSoftwareVersion.clone()
        val actor =
            try {
                actorFactory.create(
                    attempt.route.routeHost,
                    attempt.route.quicPort,
                    binding,
                    retainedCapabilityBits,
                    softwareVersion,
                    if (attempt.preferred) {
                        StreamingEarlyAdmissionPolicy.ALLOW
                    } else {
                        StreamingEarlyAdmissionPolicy.REQUIRE_ONE_RTT
                    },
                    StreamingConnectionListener { event ->
                        onAttemptEvent(attempt, event)
                    },
                )
            } catch (failure: Throwable) {
                if (isRouteRaceFatal(failure)) {
                    abortFatalConstruction(failure)
                }
                onConstructionFailed(attempt, failure)
                return
            } finally {
                Arrays.fill(softwareVersion, 0.toByte())
            }
        attempt.actor = actor
        val retained =
            synchronized(this) {
                launchingAttempts -= 1
                if (state == State.RACING && winner == null) {
                    active[attempt.route.routeId] = attempt
                    true
                } else {
                    false
                }
            }
        if (!retained) {
            closeActorQuietly(actor)
            return
        }

        val accepted =
            try {
                actor.start()
            } catch (failure: Throwable) {
                if (isRouteRaceFatal(failure)) {
                    abortFatalStart(failure)
                }
                false
            }
        if (accepted) {
            synchronized(this) {
                anyStartAccepted = true
            }
        } else {
            onStartRejected(attempt)
        }
    }

    /**
     * Fail the complete Host race when a Route actor cannot be constructed safely.
     *
     * <p>Fatal VM failures must never be converted into an ordinary Route miss or hidden inside a
     * scheduled-executor future. This method restores the reserved launch slot, prevents any later
     * backfill, closes already-created attempts, publishes one terminal owner event so the outer
     * runtime releases its Host reservation, and then rethrows the original fatal failure.
     *
     * @param failure Fatal VM failure to preserve and rethrow.
     * @throws VirtualMachineError Always rethrows a supplied VM failure.
     * @throws ThreadDeath Always rethrows a supplied thread-termination request.
     */
    private fun abortFatalConstruction(failure: Throwable): Nothing = abortFatalRace(failure, releaseLaunchReservation = true)

    /**
     * Fail the complete Host race when a registered Route actor cannot start safely.
     *
     * <p>The actor is already present in [active], so fatal cleanup closes it together with every
     * other attempt. This prevents a fatal failure thrown on the scheduler thread from being
     * retained only by its `Future` while the outer runtime remains permanently reserved.
     *
     * @param failure Fatal VM failure to preserve and rethrow.
     * @throws VirtualMachineError Always rethrows a supplied VM failure.
     * @throws ThreadDeath Always rethrows a supplied thread-termination request.
     */
    private fun abortFatalStart(failure: Throwable): Nothing = abortFatalRace(failure, releaseLaunchReservation = false)

    /**
     * Atomically terminate a Route race after a fatal lower-level lifecycle failure.
     *
     * @param failure Fatal VM failure to preserve and rethrow.
     * @param releaseLaunchReservation Whether construction failed before actor registration.
     * @throws VirtualMachineError Always rethrows a supplied VM failure.
     * @throws ThreadDeath Always rethrows a supplied thread-termination request.
     */
    private fun abortFatalRace(
        failure: Throwable,
        releaseLaunchReservation: Boolean,
    ): Nothing {
        val cleanup =
            synchronized(this) {
                if (releaseLaunchReservation) {
                    launchingAttempts -= 1
                    check(launchingAttempts >= 0) {
                        "Route construction completed without a reserved launch slot"
                    }
                }
                if (state == State.TERMINAL) {
                    null
                } else {
                    state = State.TERMINAL
                    winner = null
                    val cancellation = staggerCancellation
                    staggerArmed = false
                    staggerCancellation = null
                    val actors = active.values.mapNotNull { it.actor }
                    active.clear()
                    orderedRoutes.clear()
                    lastTerminalEvent = null
                    Arrays.fill(retainedSoftwareVersion, 0.toByte())
                    Arrays.fill(retainedHostId, 0.toByte())
                    Pair(cancellation, actors)
                }
            }
        if (cleanup != null) {
            preservePrimaryFailure(failure) {
                cleanup.first?.close()
            }
            for (actor in cleanup.second) {
                preservePrimaryFailure(failure, actor::close)
            }
            preservePrimaryFailure(failure) {
                listener.onEvent(
                    StreamingConnectionEvent.Failed(
                        0,
                        StreamingConnectionFailure.START_FAILED,
                        failure,
                    ),
                )
            }
        }
        throw failure
    }

    /** Convert constructor failure into an exhausted-attempt result or immediate backfill. */
    private fun onConstructionFailed(
        attempt: Attempt,
        failure: Throwable,
    ) {
        val terminal =
            synchronized(this) {
                launchingAttempts -= 1
                lastTerminalEvent =
                    StreamingConnectionEvent.Failed(
                        0,
                        StreamingConnectionFailure.START_FAILED,
                        failure,
                    )
                claimExhaustedTerminalLocked()
            }
        if (terminal != null) {
            publishTerminal(terminal)
        } else {
            launchAvailableAttempts()
            armStaggerIfNeeded()
        }
    }

    /** Convert synchronous start rejection into an exhausted result or immediate backfill. */
    private fun onStartRejected(attempt: Attempt) {
        val actor = attempt.actor
        val terminal =
            synchronized(this) {
                if (winner === attempt) {
                    state = State.TERMINAL
                    winner = null
                    active.remove(attempt.route.routeId)
                    StreamingConnectionEvent.Failed(
                        0,
                        StreamingConnectionFailure.START_FAILED,
                        IllegalStateException("Route actor published READY then rejected start"),
                    )
                } else if (active.remove(attempt.route.routeId) === attempt) {
                    lastTerminalEvent =
                        StreamingConnectionEvent.Failed(
                            0,
                            StreamingConnectionFailure.START_FAILED,
                            null,
                        )
                    claimExhaustedTerminalLocked()
                } else {
                    null
                }
            }
        actor?.let(::closeActorQuietly)
        if (terminal != null) {
            publishTerminal(terminal)
        } else {
            launchAvailableAttempts()
            armStaggerIfNeeded()
        }
    }

    /** Process one candidate callback without ever holding the race lock during publication. */
    private fun onAttemptEvent(
        attempt: Attempt,
        event: StreamingConnectionEvent,
    ) {
        when (event) {
            is StreamingConnectionEvent.Ready -> selectWinner(attempt, event)

            is StreamingConnectionEvent.Closed,
            is StreamingConnectionEvent.Failed,
            -> onAttemptTerminal(attempt, event)

            else -> forwardWinnerEvent(attempt, event)
        }
    }

    /** Atomically select the first authenticated READY attempt and close every loser. */
    private fun selectWinner(
        attempt: Attempt,
        event: StreamingConnectionEvent.Ready,
    ) {
        val selection =
            synchronized(this) {
                if (state != State.RACING || active[attempt.route.routeId] !== attempt) {
                    null
                } else {
                    state = State.READY
                    winner = attempt
                    val cancellation = staggerCancellation
                    staggerArmed = false
                    staggerCancellation = null
                    val losers =
                        active.values
                            .filter { it !== attempt }
                            .mapNotNull { it.actor }
                    active.entries.removeAll { it.value !== attempt }
                    orderedRoutes.clear()
                    lastTerminalEvent = null
                    Triple(cancellation, losers, retainedHostId.clone())
                }
            }
        if (selection == null) {
            discardEvent(event)
            return
        }
        closeQuietly(selection.first)
        selection.second.forEach(::closeActorQuietly)
        val selectedEvent =
            StreamingConnectionEvent.Ready(
                event.generation,
                event.response,
                event.negotiatedCapabilityBits,
                StreamingRouteCoordinates(
                    attempt.route.routeHost,
                    attempt.route.quicPort,
                ),
            )
        try {
            // Queue durable history at the winner-selection linearization point. An upper-layer
            // READY callback may synchronously close and reconnect the same Host, so deferring
            // this enqueue until after publication could reverse the two READY observations.
            recordReadyBestEffort(selection.third, attempt.route)
            listener.onEvent(selectedEvent)
        } finally {
            Arrays.fill(selection.third, 0.toByte())
        }
    }

    /** Forward only the selected winner's post-READY event. */
    private fun forwardWinnerEvent(
        attempt: Attempt,
        event: StreamingConnectionEvent,
    ) {
        val selected =
            synchronized(this) {
                state == State.READY && winner === attempt
            }
        if (selected) {
            listener.onEvent(event)
        } else {
            discardEvent(event)
        }
    }

    /** Backfill pre-READY terminal attempts or forward the winner's sole terminal event. */
    private fun onAttemptTerminal(
        attempt: Attempt,
        event: StreamingConnectionEvent,
    ) {
        val forwardWinner: Boolean
        val terminal: StreamingConnectionEvent?
        synchronized(this) {
            forwardWinner = state == State.READY && winner === attempt
            if (forwardWinner) {
                state = State.TERMINAL
                winner = null
                active.clear()
                terminal = event
            } else if (state == State.RACING && active.remove(attempt.route.routeId) === attempt) {
                lastTerminalEvent = event
                terminal = claimExhaustedTerminalLocked()
            } else {
                terminal = null
            }
        }
        if (forwardWinner) {
            publishTerminal(event)
        } else if (terminal != null) {
            publishTerminal(terminal)
        } else {
            discardEvent(event)
            launchAvailableAttempts()
            armStaggerIfNeeded()
        }
    }

    /** Claim terminal ownership after every candidate and pending launch is exhausted. */
    private fun claimExhaustedTerminalLocked(): StreamingConnectionEvent? {
        if (state != State.RACING || active.isNotEmpty() || launchingAttempts != 0 ||
            orderedRoutes.isNotEmpty()
        ) {
            return null
        }
        state = State.TERMINAL
        val terminal =
            lastTerminalEvent
                ?: StreamingConnectionEvent.Failed(
                    0,
                    StreamingConnectionFailure.START_FAILED,
                    null,
                )
        lastTerminalEvent = null
        return terminal
    }

    /** Publish a claimed terminal after canceling the stagger outside the race lock. */
    private fun publishTerminal(event: StreamingConnectionEvent) {
        val cancellation =
            synchronized(this) {
                val owned = staggerCancellation
                staggerArmed = false
                staggerCancellation = null
                winner = null
                active.clear()
                orderedRoutes.clear()
                Arrays.fill(retainedSoftwareVersion, 0.toByte())
                Arrays.fill(retainedHostId, 0.toByte())
                owned
            }
        closeQuietly(cancellation)
        listener.onEvent(event)
    }

    /** Record one selected authenticated winner before its reentrant upper-layer publication. */
    private fun recordReadyBestEffort(
        hostId: ByteArray,
        route: PairedHostRoute,
    ) {
        try {
            val now = wallClockEpochMillis()
            if (now >= 0) {
                readyRecorder(
                    hostId,
                    route.routeId,
                    route.coordinateGeneration,
                    route.routeHost,
                    route.quicPort,
                    now,
                )
            }
        } catch (failure: Throwable) {
            if (isRouteRaceFatal(failure)) {
                throw failure
            }
        }
    }

    /** Return the winner only while READY remains pinned. */
    private fun winnerActor(): StreamingSessionActor? =
        synchronized(this) {
            if (state == State.READY) winner?.actor else null
        }

    private companion object {
        const val ROUTE_STAGGER_MILLIS = 150L
        const val MAXIMUM_CONCURRENT_ATTEMPTS = 2

        /**
         * Move the highest Host-local READY sequence to the front, preserving priority elsewhere.
         * Wall-clock epoch is presentation-only and never affects Route selection.
         */
        fun validateAndOrderRoutes(
            routes: List<PairedHostRoute>,
            binding: HostSecurityBinding,
            capabilityBits: Long,
            softwareVersionUtf8: ByteArray,
        ): List<PairedHostRoute> {
            require(routes.size <= HostSecurityStore.MAXIMUM_ROUTES_PER_HOST) {
                "Route Set exceeds the durable maximum"
            }
            require(routes.map { it.routeId }.toSet().size == routes.size) {
                "Route Set contains duplicate stable Route IDs"
            }
            val readySequences = routes.mapNotNull { it.readySequence }
            require(readySequences.toSet().size == readySequences.size) {
                "Route Set contains duplicate Host-local READY sequences"
            }
            require(capabilityBits and StreamingAdmissionResponse.CAPABILITY_MASK.inv() == 0L) {
                "capabilityBits contains undefined protocol-v1 bits"
            }
            require(softwareVersionUtf8.isNotEmpty()) { "softwareVersionUtf8 is required" }
            val bindingHostId = binding.hostId
            try {
                for (route in routes) {
                    val routeHostId = route.hostId
                    try {
                        require(java.security.MessageDigest.isEqual(bindingHostId, routeHostId)) {
                            "Every Route must belong to the bound Host ID"
                        }
                    } finally {
                        Arrays.fill(routeHostId, 0.toByte())
                    }
                }
            } finally {
                Arrays.fill(bindingHostId, 0.toByte())
            }
            val enabled = routes.filter { it.enabled }
            require(enabled.isNotEmpty()) { "At least one enabled Route is required" }
            val stable = enabled.sortedWith(compareBy<PairedHostRoute> { it.priority }.thenBy { it.routeId })
            val latestReadySequence = stable.mapNotNull { it.readySequence }.maxOrNull()
            val recent = latestReadySequence?.let { latest -> stable.first { it.readySequence == latest } }
            return if (recent == null) stable else listOf(recent) + stable.filter { it !== recent }
        }
    }
}

/** Clear move-only media payloads that cannot cross the selected Route boundary. */
private fun discardEvent(event: StreamingConnectionEvent) {
    when (event) {
        is StreamingConnectionEvent.VideoAccessUnit -> event.clearForDiscard()
        is StreamingConnectionEvent.AudioPcmBlock -> event.clearForDiscard()
        else -> Unit
    }
}

/** Close a timer without allowing ordinary scheduler failures into connection state. */
private fun closeQuietly(closeable: Closeable?) {
    try {
        closeable?.close()
    } catch (failure: Throwable) {
        if (isRouteRaceFatal(failure)) {
            throw failure
        }
    }
}

/** Close one lower-level actor without interrupting remaining loser cleanup. */
private fun closeActorQuietly(actor: StreamingSessionActor) {
    try {
        actor.close()
    } catch (failure: Throwable) {
        if (isRouteRaceFatal(failure)) {
            throw failure
        }
    }
}

/**
 * Run fatal-path cleanup without replacing its primary VM failure.
 *
 * @param primary Original fatal failure that must be rethrown.
 * @param cleanup Best-effort cleanup or terminal-publication action.
 */
private inline fun preservePrimaryFailure(
    primary: Throwable,
    cleanup: () -> Unit,
) {
    try {
        cleanup()
    } catch (secondary: Throwable) {
        if (secondary !== primary) {
            primary.addSuppressed(secondary)
        }
    }
}

/** Identify failures that must not be sanitized into local Route outcomes. */
private fun isRouteRaceFatal(failure: Throwable): Boolean = failure is VirtualMachineError || failure is ThreadDeath
