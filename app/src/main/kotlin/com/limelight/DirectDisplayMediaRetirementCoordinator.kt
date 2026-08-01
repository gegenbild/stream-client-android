package com.limelight

import java.io.Closeable
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * One media resource transferred out of an Activity attempt for asynchronous retirement.
 *
 * @property description Stable diagnostic name of the platform resource.
 * @param requestClose Idempotent bounded close request.
 * @param shutdownComplete Probe that becomes true only after the owned worker and backend exit.
 */
internal class DirectDisplayMediaRetirementTarget(
    val description: String,
    private val requestClose: () -> Unit,
    private val shutdownComplete: () -> Boolean,
) {
    init {
        require(description.isNotBlank()) {
            "description must not be blank"
        }
    }

    /** Request bounded closure of this exact resource. */
    fun close() {
        requestClose()
    }

    /** Return whether the resource's unique backend worker has terminated. */
    val isShutdownComplete: Boolean
        get() = shutdownComplete()
}

/**
 * Retires one Activity attempt's AudioTrack and MediaCodec concurrently off the main thread.
 *
 * <p>Exactly one retirement generation may exist at a time and it owns at most two targets. A
 * generation remains active after bounded target close calls return until both underlying media
 * workers report termination. This deliberately prevents rapid Surface recreation from creating
 * an unbounded tail of stuck vendor workers. [close] is nonblocking: it suppresses the pending
 * lifecycle callback and lets already-owned cleanup finish on daemon threads.
 */
internal class DirectDisplayMediaRetirementCoordinator : Closeable {
    private val lock = Any()
    private val workerIds = AtomicInteger()
    private val executor =
        ThreadPoolExecutor(
            MAXIMUM_TARGETS,
            MAXIMUM_TARGETS,
            0L,
            TimeUnit.MILLISECONDS,
            ArrayBlockingQueue<Runnable>(MAXIMUM_TARGETS),
            ThreadFactory { runnable ->
                Thread(
                    runnable,
                    "Artemis-DirectDisplay-MediaRetirement-${workerIds.incrementAndGet()}",
                ).apply {
                    isDaemon = true
                }
            },
            ThreadPoolExecutor.AbortPolicy(),
        )

    private var activeRetirement: Retirement? = null
    private var closed = false

    /** Return whether an old media generation still owns a backend worker. */
    val isRetirementInProgress: Boolean
        get() = synchronized(lock) { activeRetirement != null }

    /**
     * Transfer one or two attempt-owned targets for parallel eventual cleanup.
     *
     * <p>The completion callback runs on the final retirement worker. Callers that own UI state
     * must dispatch it to the main looper. A second generation is rejected by invariant because
     * the Activity must not create new media while [isRetirementInProgress] is true.
     *
     * @param targets Distinct Audio and/or Video resources from one attempt.
     * @param onComplete Callback after every target worker actually terminates.
     */
    fun retire(
        targets: List<DirectDisplayMediaRetirementTarget>,
        onComplete: () -> Unit,
    ) {
        require(targets.size in 1..MAXIMUM_TARGETS) {
            "one or two media targets are required"
        }
        val retirement = Retirement(targets.size, onComplete)
        synchronized(lock) {
            check(!closed) {
                "media retirement coordinator is closed"
            }
            check(activeRetirement == null) {
                "a media retirement generation is already active"
            }
            activeRetirement = retirement
            for (target in targets) {
                executor.execute {
                    retireTarget(target)
                    targetCompleted(retirement)
                }
            }
        }
    }

    /** Suppress pending callbacks and stop accepting generations without delaying the caller. */
    override fun close() {
        synchronized(lock) {
            if (closed) {
                return
            }
            closed = true
            activeRetirement?.completion = null
            executor.shutdown()
        }
    }

    /** Request close once, then retain ownership until the backend worker terminates. */
    private fun retireTarget(target: DirectDisplayMediaRetirementTarget) {
        try {
            target.close()
        } catch (failure: Throwable) {
            if (failure is VirtualMachineError || failure is ThreadDeath) {
                throw failure
            }
            LimeLog.warning(
                "Direct display ${target.description} close failed: " +
                    failure.javaClass.simpleName,
            )
        }

        var restoreInterrupt = false
        var reportedProbeFailure = false
        while (true) {
            val complete =
                try {
                    target.isShutdownComplete
                } catch (failure: Throwable) {
                    if (failure is VirtualMachineError || failure is ThreadDeath) {
                        throw failure
                    }
                    if (!reportedProbeFailure) {
                        reportedProbeFailure = true
                        LimeLog.warning(
                            "Direct display ${target.description} shutdown probe failed: " +
                                failure.javaClass.simpleName,
                        )
                    }
                    false
                }
            if (complete) {
                break
            }
            try {
                Thread.sleep(SHUTDOWN_POLL_MILLIS)
            } catch (_: InterruptedException) {
                restoreInterrupt = true
            }
        }
        if (restoreInterrupt) {
            Thread.currentThread().interrupt()
        }
    }

    /** Release one target and publish the generation callback exactly once. */
    private fun targetCompleted(retirement: Retirement) {
        val completion =
            synchronized(lock) {
                check(activeRetirement === retirement) {
                    "completed media target did not belong to the active retirement"
                }
                retirement.remainingTargets--
                check(retirement.remainingTargets >= 0) {
                    "media retirement accounting became negative"
                }
                if (retirement.remainingTargets == 0) {
                    activeRetirement = null
                    retirement.completion.also {
                        retirement.completion = null
                    }
                } else {
                    null
                }
            }
        completion?.let { callback ->
            try {
                callback()
            } catch (failure: Throwable) {
                if (failure is VirtualMachineError || failure is ThreadDeath) {
                    throw failure
                }
            }
        }
    }

    /** Mutable accounting retained only for one bounded retirement generation. */
    private class Retirement(
        var remainingTargets: Int,
        var completion: (() -> Unit)?,
    )

    private companion object {
        const val MAXIMUM_TARGETS = 2
        const val SHUTDOWN_POLL_MILLIS = 10L
    }
}
