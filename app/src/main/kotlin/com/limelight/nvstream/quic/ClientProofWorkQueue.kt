package com.limelight.nvstream.quic

import java.io.Closeable
import java.util.Arrays
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executor
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.Semaphore
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Identifies the protocol exchange that requested a Client Proof.
 */
enum class ClientProofKind {
    /** A proof for the pairing connection. */
    PAIRING,

    /** A proof for an authenticated streaming connection. */
    STREAMING,
}

/**
 * Terminal result of one queued Client Proof request.
 *
 * @property requestId Process-local request identifier.
 * @property generation Opaque connection-generation bits supplied by the caller.
 * @property kind Protocol exchange that requested the proof.
 */
sealed class ClientProofCompletion(
    val requestId: Long,
    val generation: Long,
    val kind: ClientProofKind,
) {
    /**
     * A proof that was signed and encoded before its deadline.
     *
     * @param requestId Process-local request identifier.
     * @param generation Opaque connection-generation bits supplied by the caller.
     * @param kind Protocol exchange that requested the proof.
     * @param payload Canonical shared-codec CLIENT_PROOF payload.
     */
    class Success internal constructor(
        requestId: Long,
        generation: Long,
        kind: ClientProofKind,
        payload: ByteArray,
    ) : ClientProofCompletion(requestId, generation, kind), Closeable {
        private val encodedPayload = payload.clone()
        private val closed = AtomicBoolean(false)

        /**
         * Return a defensive copy of the canonical CLIENT_PROOF payload.
         *
         * @return Encoded proof payload.
         */
        @Synchronized
        fun getPayload(): ByteArray {
            check(!closed.get()) {
                "Client Proof payload has been destroyed"
            }
            return encodedPayload.clone()
        }

        /**
         * Overwrite the retained encoded proof. This operation is idempotent.
         */
        @Synchronized
        override fun close() {
            if (closed.compareAndSet(false, true)) {
                Arrays.fill(encodedPayload, 0.toByte())
            }
        }
    }

    /**
     * Signing, credential validation, or canonical encoding failed.
     *
     * @property cause Original non-fatal failure.
     */
    class SigningFailed internal constructor(
        requestId: Long,
        generation: Long,
        kind: ClientProofKind,
        val cause: Throwable,
    ) : ClientProofCompletion(requestId, generation, kind)

    /**
     * The request did not finish within the proof deadline.
     */
    class TimedOut internal constructor(
        requestId: Long,
        generation: Long,
        kind: ClientProofKind,
    ) : ClientProofCompletion(requestId, generation, kind)

    /**
     * The caller cancelled the request before it reached another terminal state.
     */
    class Cancelled internal constructor(
        requestId: Long,
        generation: Long,
        kind: ClientProofKind,
    ) : ClientProofCompletion(requestId, generation, kind)

    /**
     * The request could not be admitted to the bounded worker.
     *
     * @property reason Why the worker rejected the request.
     */
    class Rejected internal constructor(
        requestId: Long,
        generation: Long,
        kind: ClientProofKind,
        val reason: RejectionReason,
    ) : ClientProofCompletion(requestId, generation, kind)

    /**
     * Reasons that a Client Proof request can be rejected before execution.
     */
    enum class RejectionReason {
        /** The process-wide maximum number of outstanding proof requests was reached. */
        QUEUE_FULL,

        /** The proof worker has been closed. */
        CLOSED,
    }
}

/**
 * Receives the sole terminal completion attempt for an admitted or rejected proof request.
 *
 * <p>The callback is submitted exactly once to the caller-owned executor. A caller that shuts down
 * that executor accepts that the completion can no longer be delivered. A successfully delivered
 * [ClientProofCompletion.Success] transfers payload ownership to the callback, which must close it.
 * The worker closes an undeliverable success or one whose callback throws.
 */
fun interface ClientProofCallback {
    /**
     * Handle a terminal Client Proof result.
     *
     * @param completion Success, failure, timeout, cancellation, or rejection.
     */
    fun onComplete(completion: ClientProofCompletion)
}

/**
 * Cancellation handle for one proof request.
 *
 * @property requestId Process-local request identifier.
 * @property generation Opaque connection-generation bits supplied by the caller.
 * @property kind Protocol exchange that requested the proof.
 */
class ClientProofSubmission internal constructor(
    val requestId: Long,
    val generation: Long,
    val kind: ClientProofKind,
    cancelAction: () -> Boolean,
) {
    private val cancellation = AtomicReference<(() -> Boolean)?>(cancelAction)

    /**
     * Attempt to make cancellation the terminal result.
     *
     * <p>Android Keystore work that has already started is not interrupted. Its late result is
     * discarded and its private input copies are cleared when the provider returns.
     *
     * @return Whether cancellation won the terminal-state race.
     */
    fun cancel(): Boolean = cancellation.get()?.invoke() ?: false

    /**
     * Drop the bound Work reference after reaching a terminal state.
     */
    internal fun detach() {
        cancellation.set(null)
    }
}

/**
 * Process-wide bounded worker for Android Keystore-backed Client Proofs.
 *
 * <p>Create one instance in the QUIC security service and share it across connections. The worker
 * serializes Keystore access, admits at most eight outstanding requests by default, and applies a
 * 1.5-second deadline from submission through canonical payload encoding. Callbacks carry an
 * opaque connection generation so stale results can never be sent on a replacement connection.
 *
 * @param signer Synchronous Client Proof signer.
 * @param maxOutstanding Maximum running plus queued requests.
 * @param deadlineMillis Deadline measured from submission.
 */
class ClientProofWorkQueue @JvmOverloads constructor(
    private val signer: ClientProofSigner,
    maxOutstanding: Int = DEFAULT_MAX_OUTSTANDING,
    deadlineMillis: Long = DEFAULT_DEADLINE_MILLIS,
) : Closeable {
    private val worker = BoundedDeadlineWorker(maxOutstanding, deadlineMillis)

    /**
     * Queue a Pairing CLIENT_PROOF.
     *
     * <p>The Host identity fields are snapshotted without retaining the secret-owning invitation.
     * The exporter and admission hash are copied before this method returns, so callers may clear
     * their originals immediately.
     *
     * @param generation Opaque connection generation.
     * @param invitation Fully validated invitation.
     * @param credential Per-Host candidate credential.
     * @param exporter Exact 32-byte regular TLS exporter.
     * @param admissionHash Exact 32-byte canonical PAIR_REQUEST hash.
     * @param callbackExecutor Executor that owns connection state.
     * @param callback Terminal completion callback.
     * @return Cancellation handle.
     */
    fun submitPairing(
        generation: Long,
        invitation: PairingInvitation,
        credential: ClientCredential,
        exporter: ByteArray,
        admissionHash: ByteArray,
        callbackExecutor: Executor,
        callback: ClientProofCallback,
    ): ClientProofSubmission {
        ClientProofTranscript.requireLength(exporter, 32, "exporter")
        ClientProofTranscript.requireLength(admissionHash, 32, "admissionHash")
        val hostId = invitation.hostId
        val hostIdentity = invitation.hostIdentity
        val exporterCopy = exporter.clone()
        val admissionHashCopy = admissionHash.clone()
        return worker.submit(
            generation,
            ClientProofKind.PAIRING,
            callbackExecutor,
            callback,
            arrayOf(hostId, hostIdentity, exporterCopy, admissionHashCopy),
        ) {
            signer
                .signPairing(
                    hostId,
                    hostIdentity,
                    credential,
                    exporterCopy,
                    admissionHashCopy,
                ).encodePayload()
        }
    }

    /**
     * Queue a Streaming CLIENT_PROOF.
     *
     * <p>The exporter and admission hash are copied before this method returns, so callers may
     * clear their originals immediately.
     *
     * @param generation Opaque connection generation.
     * @param binding Durable per-Host security binding.
     * @param exporter Exact 32-byte regular TLS exporter.
     * @param admissionHash Exact 32-byte canonical CLIENT_HELLO hash.
     * @param callbackExecutor Executor that owns connection state.
     * @param callback Terminal completion callback.
     * @return Cancellation handle.
     */
    @JvmOverloads
    fun submitStreaming(
        generation: Long,
        binding: HostSecurityBinding,
        exporter: ByteArray,
        admissionHash: ByteArray,
        callbackExecutor: Executor,
        callback: ClientProofCallback,
        minor: Int = 1,
    ): ClientProofSubmission {
        ClientProofTranscript.requireLength(exporter, 32, "exporter")
        ClientProofTranscript.requireLength(admissionHash, 32, "admissionHash")
        val exporterCopy = exporter.clone()
        val admissionHashCopy = admissionHash.clone()
        return worker.submit(
            generation,
            ClientProofKind.STREAMING,
            callbackExecutor,
            callback,
            arrayOf(exporterCopy, admissionHashCopy),
        ) {
            signer
                .signStreaming(binding, exporterCopy, admissionHashCopy, minor)
                .encodePayload()
        }
    }

    /**
     * Cancel every non-terminal request for one obsolete connection generation.
     *
     * @param generation Opaque connection generation.
     * @return Number of requests for which cancellation won.
     */
    fun cancelGeneration(generation: Long): Int = worker.cancelGeneration(generation)

    /**
     * Reject future work and terminate every current request.
     *
     * <p>Running Android Keystore calls are allowed to return naturally and are never interrupted.
     */
    override fun close() {
        worker.close()
    }

    companion object {
        /** Default maximum running plus queued proof requests. */
        const val DEFAULT_MAX_OUTSTANDING: Int = 8

        /** Default proof deadline, below the protocol's two-second admission deadline. */
        const val DEFAULT_DEADLINE_MILLIS: Long = 1_500
    }
}

/**
 * Generic bounded/deadline executor kept independent from Android and JNI for deterministic tests.
 */
internal class BoundedDeadlineWorker(
    maxOutstanding: Int,
    private val deadlineMillis: Long,
) : Closeable {
    private enum class State {
        QUEUED,
        RUNNING,
        SUCCEEDED,
        SIGNING_FAILED,
        TIMED_OUT,
        CANCELLED,
        CLOSED,
    }

    private val closed = AtomicBoolean(false)
    private val permits: Semaphore
    private val requestIds = AtomicLong(1)
    private val active = ConcurrentHashMap<Long, Work>()
    private val executor: ThreadPoolExecutor
    private val deadlineExecutor: ScheduledThreadPoolExecutor

    init {
        require(maxOutstanding in 1..64) {
            "maxOutstanding must be between 1 and 64"
        }
        require(deadlineMillis in 1..60_000) {
            "deadlineMillis must be between 1 and 60000"
        }
        permits = Semaphore(maxOutstanding)
        executor =
            ThreadPoolExecutor(
                1,
                1,
                0,
                TimeUnit.MILLISECONDS,
                ArrayBlockingQueue(maxOutstanding),
                NamedDaemonThreadFactory("Artemis-Proof"),
                ThreadPoolExecutor.AbortPolicy(),
            )
        deadlineExecutor =
            ScheduledThreadPoolExecutor(
                1,
                NamedDaemonThreadFactory("Artemis-Proof-Deadline"),
            ).apply {
                removeOnCancelPolicy = true
                setExecuteExistingDelayedTasksAfterShutdownPolicy(false)
            }
    }

    /**
     * Submit one byte-producing operation with independently owned sensitive buffers.
     */
    fun submit(
        generation: Long,
        kind: ClientProofKind,
        callbackExecutor: Executor,
        callback: ClientProofCallback,
        sensitiveBuffers: Array<ByteArray>,
        operation: () -> ByteArray,
    ): ClientProofSubmission {
        val requestId = requestIds.getAndIncrement()
        if (closed.get()) {
            clear(sensitiveBuffers)
            dispatch(
                callbackExecutor,
                callback,
                ClientProofCompletion.Rejected(
                    requestId,
                    generation,
                    kind,
                    ClientProofCompletion.RejectionReason.CLOSED,
                ),
            )
            return terminalSubmission(requestId, generation, kind)
        }
        if (!permits.tryAcquire()) {
            clear(sensitiveBuffers)
            dispatch(
                callbackExecutor,
                callback,
                ClientProofCompletion.Rejected(
                    requestId,
                    generation,
                    kind,
                    ClientProofCompletion.RejectionReason.QUEUE_FULL,
                ),
            )
            return terminalSubmission(requestId, generation, kind)
        }

        val work =
            Work(
                requestId,
                generation,
                kind,
                callbackExecutor,
                callback,
                sensitiveBuffers,
                operation,
            )
        active[requestId] = work
        if (closed.get()) {
            work.closeByOwner()
            return work.submission()
        }

        try {
            work.deadlineTask =
                deadlineExecutor.schedule(
                    work::timeout,
                    deadlineMillis,
                    TimeUnit.MILLISECONDS,
                )
            executor.execute(work)
        } catch (_: RejectedExecutionException) {
            work.reject(
                if (closed.get()) {
                    ClientProofCompletion.RejectionReason.CLOSED
                } else {
                    ClientProofCompletion.RejectionReason.QUEUE_FULL
                },
            )
        }
        return work.submission()
    }

    /**
     * Cancel all active work carrying one generation stamp.
     */
    fun cancelGeneration(generation: Long): Int {
        var cancelled = 0
        for (work in active.values) {
            if (work.generation == generation && work.cancel()) {
                cancelled++
            }
        }
        return cancelled
    }

    /**
     * Close the worker without interrupting a running security-provider call.
     */
    override fun close() {
        if (!closed.compareAndSet(false, true)) {
            return
        }
        for (work in active.values) {
            work.closeByOwner()
        }
        deadlineExecutor.shutdownNow()
        executor.shutdown()
    }

    private fun terminalSubmission(
        requestId: Long,
        generation: Long,
        kind: ClientProofKind,
    ): ClientProofSubmission =
        ClientProofSubmission(requestId, generation, kind) { false }

    private inner class Work(
        val requestId: Long,
        val generation: Long,
        val kind: ClientProofKind,
        private val callbackExecutor: Executor,
        private val callback: ClientProofCallback,
        private val sensitiveBuffers: Array<ByteArray>,
        private val operation: () -> ByteArray,
    ) : Runnable {
        private val state = AtomicReference(State.QUEUED)
        private val resourcesReleased = AtomicBoolean(false)
        private val submittedNanos = System.nanoTime()
        private val submission =
            ClientProofSubmission(requestId, generation, kind, ::cancel)

        @Volatile
        var deadlineTask: ScheduledFuture<*>? = null

        fun submission(): ClientProofSubmission = submission

        override fun run() {
            if (!state.compareAndSet(State.QUEUED, State.RUNNING)) {
                releaseResources()
                return
            }

            var payload: ByteArray? = null
            try {
                if (deadlineElapsed()) {
                    timeout()
                    return
                }
                payload = operation()
                if (deadlineElapsed()) {
                    timeout()
                } else if (state.compareAndSet(State.RUNNING, State.SUCCEEDED)) {
                    deadlineTask?.cancel(false)
                    val completion =
                        ClientProofCompletion.Success(requestId, generation, kind, payload)
                    Arrays.fill(payload, 0.toByte())
                    payload = null
                    deliverAfterRelease(completion)
                }
            } catch (failure: Throwable) {
                if (failure is VirtualMachineError || failure is ThreadDeath) {
                    throw failure
                }
                if (deadlineElapsed()) {
                    timeout()
                } else if (state.compareAndSet(State.RUNNING, State.SIGNING_FAILED)) {
                    deadlineTask?.cancel(false)
                    deliverAfterRelease(
                        ClientProofCompletion.SigningFailed(
                            requestId,
                            generation,
                            kind,
                            failure,
                        ),
                    )
                }
            } finally {
                payload?.let { Arrays.fill(it, 0.toByte()) }
                releaseResources()
            }
        }

        fun timeout() {
            val previous = transitionFromActive(State.TIMED_OUT) ?: return
            if (previous == State.QUEUED) {
                executor.remove(this)
            }
            if (previous == State.QUEUED) {
                deliverAfterRelease(
                    ClientProofCompletion.TimedOut(requestId, generation, kind),
                )
            } else {
                deliver(ClientProofCompletion.TimedOut(requestId, generation, kind))
            }
        }

        fun cancel(): Boolean {
            val previous = transitionFromActive(State.CANCELLED) ?: return false
            deadlineTask?.cancel(false)
            if (previous == State.QUEUED) {
                executor.remove(this)
            }
            if (previous == State.QUEUED) {
                deliverAfterRelease(
                    ClientProofCompletion.Cancelled(requestId, generation, kind),
                )
            } else {
                deliver(ClientProofCompletion.Cancelled(requestId, generation, kind))
            }
            return true
        }

        fun closeByOwner() {
            val previous = transitionFromActive(State.CLOSED) ?: return
            deadlineTask?.cancel(false)
            if (previous == State.QUEUED) {
                executor.remove(this)
            }
            val completion =
                ClientProofCompletion.Rejected(
                    requestId,
                    generation,
                    kind,
                    ClientProofCompletion.RejectionReason.CLOSED,
                )
            if (previous == State.QUEUED) {
                deliverAfterRelease(completion)
            } else {
                deliver(completion)
            }
        }

        fun reject(reason: ClientProofCompletion.RejectionReason) {
            if (!state.compareAndSet(State.QUEUED, State.CLOSED)) {
                return
            }
            deadlineTask?.cancel(false)
            deliverAfterRelease(
                ClientProofCompletion.Rejected(requestId, generation, kind, reason),
            )
        }

        private fun transitionFromActive(terminal: State): State? {
            while (true) {
                val current = state.get()
                if (current != State.QUEUED && current != State.RUNNING) {
                    return null
                }
                if (state.compareAndSet(current, terminal)) {
                    return current
                }
            }
        }

        private fun deadlineElapsed(): Boolean =
            System.nanoTime() - submittedNanos >=
                TimeUnit.MILLISECONDS.toNanos(deadlineMillis)

        private fun deliverAfterRelease(completion: ClientProofCompletion) {
            releaseResources()
            dispatch(callbackExecutor, callback, completion)
        }

        private fun deliver(completion: ClientProofCompletion) {
            dispatch(callbackExecutor, callback, completion)
        }

        private fun releaseResources() {
            if (!resourcesReleased.compareAndSet(false, true)) {
                return
            }
            clear(sensitiveBuffers)
            active.remove(requestId, this)
            permits.release()
            deadlineTask = null
            submission.detach()
        }
    }

    private companion object {
        fun clear(buffers: Array<ByteArray>) {
            for (buffer in buffers) {
                Arrays.fill(buffer, 0.toByte())
            }
        }

        fun dispatch(
            callbackExecutor: Executor,
            callback: ClientProofCallback,
            completion: ClientProofCompletion,
        ) {
            try {
                callbackExecutor.execute {
                    try {
                        callback.onComplete(completion)
                    } catch (failure: Throwable) {
                        destroySuccess(completion)
                        if (failure is VirtualMachineError || failure is ThreadDeath) {
                            throw failure
                        }
                        // A failed connection callback cannot affect proof-worker accounting.
                    }
                }
            } catch (failure: Throwable) {
                destroySuccess(completion)
                if (failure is VirtualMachineError || failure is ThreadDeath) {
                    throw failure
                }
                // A closed or failed connection executor is itself a terminal consumer.
            }
        }

        fun destroySuccess(completion: ClientProofCompletion) {
            if (completion is ClientProofCompletion.Success) {
                completion.close()
            }
        }
    }
}

/**
 * Creates named daemon threads so JVM tests and a closing Android process are never held open.
 */
private class NamedDaemonThreadFactory(
    private val prefix: String,
) : ThreadFactory {
    private val nextId = AtomicLong(1)

    override fun newThread(runnable: Runnable): Thread =
        Thread(runnable, "$prefix-${nextId.getAndIncrement()}").apply {
            isDaemon = true
        }
}
