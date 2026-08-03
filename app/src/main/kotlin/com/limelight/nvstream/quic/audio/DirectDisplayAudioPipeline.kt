package com.limelight.nvstream.quic.audio

import java.io.Closeable
import java.util.ArrayDeque
import java.util.concurrent.Executor
import java.util.concurrent.ThreadFactory

/**
 * Fixed PCM contract between the direct-display Opus decoder and Android playback.
 *
 * <p>Each block contains 20 ms of interleaved stereo PCM16 audio. Keeping this contract fixed
 * makes queue ownership and latency measurable: the pipeline owns at most two blocks, including
 * the block currently being written.
 */
object DirectDisplayAudioProfile {
    /** Opus and AudioTrack sample rate in hertz. */
    const val SAMPLE_RATE_HZ = 48_000

    /** Number of interleaved output channels. */
    const val CHANNEL_COUNT = 2

    /** Number of sample frames in one 20 ms PCM block. */
    const val FRAMES_PER_BLOCK = 960

    /** Number of interleaved PCM16 samples in one block. */
    const val SAMPLES_PER_BLOCK = FRAMES_PER_BLOCK * CHANNEL_COUNT

    /** Number of bytes in one interleaved PCM16 block. */
    const val BYTES_PER_BLOCK = SAMPLES_PER_BLOCK * Short.SIZE_BYTES

    /** Duration of one submitted PCM block in milliseconds. */
    const val BLOCK_DURATION_MILLIS = 20

    /** Maximum running plus queued PCM blocks retained by one renderer. */
    const val MAXIMUM_OWNED_BLOCKS = 2
}

/**
 * Result of requesting direct-display audio playback.
 */
enum class DirectDisplayAudioStartResult {
    /** The first start request was accepted and backend creation was queued. */
    STARTED,

    /** Playback had already been requested. */
    UNCHANGED,

    /** Playback had already failed terminally. */
    PLAYBACK_FAILED,

    /** The renderer was already closed. */
    CLOSED,
}

/**
 * Result of transferring one decoded PCM block to direct-display playback.
 */
enum class DirectDisplayAudioSubmitResult {
    /** The block entered the bounded playback pipeline. */
    ACCEPTED,

    /**
     * The block entered the pipeline after the oldest waiting block was discarded.
     *
     * <p>The worker pauses and flushes AudioTrack before the next write so stale buffered audio
     * cannot turn a temporary stall into persistent latency.
     */
    ACCEPTED_AFTER_REANCHOR,

    /** Playback has not been started. */
    NOT_STARTED,

    /** The array or its timeline index did not describe one fixed-profile PCM block. */
    INVALID_BLOCK,

    /** Playback had already failed terminally. */
    PLAYBACK_FAILED,

    /** The renderer was already closed. */
    CLOSED,
}

/**
 * Outcome of discarding predecessor audio and reserving a fresh playback timeline.
 */
enum class DirectDisplayAudioReplacementResult {
    /** Waiting predecessor PCM was cleared and the next successor block will reanchor playback. */
    RESET,

    /** Playback initialization has not been requested. */
    NOT_STARTED,

    /** Playback has already failed terminally. */
    PLAYBACK_FAILED,

    /** The renderer was already closed. */
    CLOSED,
}

/**
 * Stable terminal direct-display audio failure categories.
 */
enum class DirectDisplayAudioFailureReason {
    /** Android could not create and start a compatible AudioTrack. */
    BACKEND_INITIALIZATION,

    /** AudioTrack could not flush, restart, or consume a complete PCM block. */
    PLAYBACK,

    /** The playback worker failed outside a classified backend operation. */
    WORKER,
}

/**
 * One terminal direct-display audio failure.
 *
 * @property reason Stable failure category suitable for session policy.
 * @property cause Original local failure, when one exists.
 */
class DirectDisplayAudioFailure internal constructor(
    val reason: DirectDisplayAudioFailureReason,
    val cause: Throwable? = null,
) {
    override fun toString(): String = "DirectDisplayAudioFailure(reason=$reason)"
}

/**
 * Receives instance-owned direct-display audio lifecycle events.
 *
 * <p>Callbacks run on the executor selected by the renderer owner. Callback failures are
 * contained and cannot corrupt AudioTrack ownership.
 */
interface DirectDisplayAudioListener {
    /** Report that AudioTrack was created, started, and is ready for PCM. */
    fun onPlaybackReady() = Unit

    /**
     * Report the sole terminal playback failure.
     *
     * @param failure Classified terminal failure.
     */
    fun onTerminalFailure(failure: DirectDisplayAudioFailure)
}

/**
 * Injectable direct-display PCM consumer owned by one streaming session.
 */
interface DirectDisplayAudioSink : Closeable {
    /**
     * Start asynchronous playback initialization.
     *
     * @return Exact lifecycle transition result.
     */
    fun start(): DirectDisplayAudioStartResult

    /**
     * Transfer one fixed-profile decoded PCM block to playback.
     *
     * <p>Ownership transfers for every return value. The caller must not read or mutate [pcm]
     * after this call. Rejected and displaced arrays are overwritten before return; accepted
     * arrays are overwritten after the final backend write or later discard.
     *
     * @param pcm Exactly [DirectDisplayAudioProfile.SAMPLES_PER_BLOCK] interleaved samples.
     * @param firstPcmSampleIndex Nonnegative aligned first per-channel sample index.
     * @return Exact bounded admission result.
     */
    fun submitPcmBlock(
        pcm: ShortArray,
        firstPcmSampleIndex: Long,
    ): DirectDisplayAudioSubmitResult

    /**
     * Discard waiting predecessor PCM and force a platform reanchor before successor playback.
     *
     * <p>An in-progress AudioTrack write remains solely worker-owned until it returns. The next
     * successor block then pauses, flushes, and resumes the platform buffer before being written.
     *
     * @return Exact timeline-reset outcome.
     */
    fun resetForSessionReplacement(): DirectDisplayAudioReplacementResult

    /** Return whether worker shutdown and AudioTrack release have completed. */
    val isShutdownComplete: Boolean
}

/**
 * AudioTrack-shaped boundary used by the Android-free queue worker.
 */
internal interface DirectDisplayAudioBackend : Closeable {
    /**
     * Write some or all of one PCM block in blocking mode.
     *
     * @param pcm Worker-owned PCM block.
     * @param offset First interleaved sample to write.
     * @param length Maximum interleaved sample count to write.
     * @return Positive consumed sample count, or a platform error value.
     */
    fun write(
        pcm: ShortArray,
        offset: Int,
        length: Int,
    ): Int

    /** Pause, flush stale platform buffering, and resume from the newest timeline anchor. */
    fun reanchor()
}

/**
 * Creates one already-playing backend for a direct-display session.
 */
internal fun interface DirectDisplayAudioBackendFactory {
    /**
     * Create and start the backend.
     *
     * @return Ready backend.
     */
    fun create(): DirectDisplayAudioBackend
}

/**
 * Internal exception preserving stable playback policy across backend implementations.
 *
 * @property reason Stable failure category.
 * @param cause Original backend failure.
 */
internal class DirectDisplayAudioBackendException(
    val reason: DirectDisplayAudioFailureReason,
    cause: Throwable? = null,
) : RuntimeException(cause)

/**
 * Android-free two-block queue and blocking-write worker for direct-display audio.
 *
 * <p>The sole worker owns every backend operation. Submission performs only fixed-size
 * validation, bounded queue mutation, and a wake-up. When running plus queued ownership reaches
 * two blocks, a newer block replaces the oldest waiting block and schedules a pause/flush/resume
 * before the next write. The in-progress blocking write is never accessed concurrently.
 *
 * @param callbackExecutor Executor receiving lifecycle callbacks.
 * @param listener Playback lifecycle listener.
 * @param backendFactory Platform backend factory.
 * @param threadFactory Factory for the sole playback worker.
 * @param closeWaitMillis Maximum time one [close] call waits for worker cleanup.
 */
internal class DirectDisplayAudioPipeline(
    private val callbackExecutor: Executor,
    private val listener: DirectDisplayAudioListener,
    private val backendFactory: DirectDisplayAudioBackendFactory,
    threadFactory: ThreadFactory = DirectDisplayAudioThreadFactory(),
    private val closeWaitMillis: Long = DEFAULT_CLOSE_WAIT_MILLIS,
) : DirectDisplayAudioSink {
    private val lock = Object()
    private val queuedBlocks = ArrayDeque<OwnedPcmBlock>()
    private val worker: Thread

    private var backend: DirectDisplayAudioBackend? = null
    private var inFlightBlock: OwnedPcmBlock? = null
    private var ownedBlockCount = 0
    private var startRequested = false
    private var playbackReadyReported = false
    private var reanchorBeforeNextWrite = false
    private var terminalFailure: DirectDisplayAudioFailure? = null
    private var closed = false

    init {
        require(closeWaitMillis > 0L) {
            "closeWaitMillis must be positive"
        }
        worker = threadFactory.newThread(::runWorker)
        require(!worker.isAlive) {
            "threadFactory must return an unstarted thread"
        }
        worker.start()
    }

    override fun start(): DirectDisplayAudioStartResult =
        synchronized(lock) {
            when {
                closed -> {
                    DirectDisplayAudioStartResult.CLOSED
                }

                terminalFailure != null -> {
                    DirectDisplayAudioStartResult.PLAYBACK_FAILED
                }

                startRequested -> {
                    DirectDisplayAudioStartResult.UNCHANGED
                }

                else -> {
                    startRequested = true
                    lock.notifyAll()
                    DirectDisplayAudioStartResult.STARTED
                }
            }
        }

    override fun submitPcmBlock(
        pcm: ShortArray,
        firstPcmSampleIndex: Long,
    ): DirectDisplayAudioSubmitResult {
        val result =
            synchronized(lock) {
                when {
                    closed -> {
                        DirectDisplayAudioSubmitResult.CLOSED
                    }

                    terminalFailure != null -> {
                        DirectDisplayAudioSubmitResult.PLAYBACK_FAILED
                    }

                    !startRequested -> {
                        DirectDisplayAudioSubmitResult.NOT_STARTED
                    }

                    pcm.size != DirectDisplayAudioProfile.SAMPLES_PER_BLOCK ||
                        !isValidPcmSampleIndex(firstPcmSampleIndex) -> {
                        DirectDisplayAudioSubmitResult.INVALID_BLOCK
                    }

                    else -> {
                        admitBlockLocked(OwnedPcmBlock(pcm, firstPcmSampleIndex))
                    }
                }
            }
        if (
            result != DirectDisplayAudioSubmitResult.ACCEPTED &&
            result != DirectDisplayAudioSubmitResult.ACCEPTED_AFTER_REANCHOR
        ) {
            clearPcm(pcm)
        }
        return result
    }

    override fun resetForSessionReplacement(): DirectDisplayAudioReplacementResult =
        synchronized(lock) {
            when {
                closed -> {
                    DirectDisplayAudioReplacementResult.CLOSED
                }

                terminalFailure != null -> {
                    DirectDisplayAudioReplacementResult.PLAYBACK_FAILED
                }

                !startRequested -> {
                    DirectDisplayAudioReplacementResult.NOT_STARTED
                }

                else -> {
                    discardQueuedLocked()
                    reanchorBeforeNextWrite = true
                    lock.notifyAll()
                    DirectDisplayAudioReplacementResult.RESET
                }
            }
        }

    /**
     * Request shutdown and wait for bounded worker cleanup.
     *
     * <p>Waiting arrays are overwritten synchronously. If one backend call remains in progress at
     * the deadline, the worker retains that exact array until the call stops or returns, then
     * overwrites it and releases the backend exactly once.
     */
    override fun close() {
        var shouldInterrupt = false
        synchronized(lock) {
            if (!closed) {
                closed = true
                discardQueuedLocked()
                lock.notifyAll()
                shouldInterrupt = true
            }
        }
        if (shouldInterrupt || worker.isAlive) {
            worker.interrupt()
        }
        if (Thread.currentThread() !== worker) {
            val restoreInterrupt = Thread.interrupted()
            var interruptedWhileJoining = false
            try {
                worker.join(closeWaitMillis)
            } catch (_: InterruptedException) {
                interruptedWhileJoining = true
            } finally {
                if (restoreInterrupt || interruptedWhileJoining) {
                    Thread.currentThread().interrupt()
                }
            }
        }
    }

    override val isShutdownComplete: Boolean
        get() = !worker.isAlive

    /** Admit one valid block while preserving the hard two-block ownership ceiling. */
    private fun admitBlockLocked(block: OwnedPcmBlock): DirectDisplayAudioSubmitResult {
        var replacedOldest = false
        if (ownedBlockCount >= DirectDisplayAudioProfile.MAXIMUM_OWNED_BLOCKS) {
            check(queuedBlocks.isNotEmpty()) {
                "two-block ownership must include a discardable waiting block"
            }
            queuedBlocks.removeFirst().clear()
            ownedBlockCount--
            reanchorBeforeNextWrite = true
            replacedOldest = true
        }
        queuedBlocks.addLast(block)
        ownedBlockCount++
        check(ownedBlockCount <= DirectDisplayAudioProfile.MAXIMUM_OWNED_BLOCKS) {
            "audio ownership exceeded the fixed two-block ceiling"
        }
        lock.notifyAll()
        return if (replacedOldest) {
            DirectDisplayAudioSubmitResult.ACCEPTED_AFTER_REANCHOR
        } else {
            DirectDisplayAudioSubmitResult.ACCEPTED
        }
    }

    /** Create the backend once, then consume blocks until shutdown or terminal failure. */
    private fun runWorker() {
        var currentBlock: OwnedPcmBlock? = null
        var hasWrittenBlock = false
        var expectedPcmSampleIndex: Long? = null
        try {
            val activeBackend = createBackendOrWait() ?: return
            backend = activeBackend
            reportPlaybackReady()
            while (true) {
                val work = awaitBlock() ?: break
                currentBlock = work.block
                if (isStopping()) {
                    releaseInFlight(work.block)
                    currentBlock = null
                    break
                }
                val timelineDiscontinuity =
                    hasWrittenBlock && expectedPcmSampleIndex != work.block.firstPcmSampleIndex
                if (work.reanchorBeforeWrite || timelineDiscontinuity) {
                    try {
                        activeBackend.reanchor()
                    } catch (failure: Throwable) {
                        throw classifyPlaybackFailure(failure)
                    }
                }
                val completed = writeCompleteBlock(activeBackend, work.block.pcm)
                if (completed) {
                    hasWrittenBlock = true
                    expectedPcmSampleIndex = nextPcmSampleIndex(work.block.firstPcmSampleIndex)
                }
                releaseInFlight(work.block)
                currentBlock = null
            }
        } catch (failure: Throwable) {
            handleWorkerFailure(failure)
            if (failure is VirtualMachineError || failure is ThreadDeath) {
                throw failure
            }
        } finally {
            currentBlock?.let(::releaseInFlight)
            try {
                backend?.close()
            } catch (failure: Throwable) {
                if (failure is VirtualMachineError || failure is ThreadDeath) {
                    throw failure
                }
            } finally {
                backend = null
                synchronized(lock) {
                    discardQueuedLocked()
                }
            }
        }
    }

    /** Wait for start and create an already-playing backend. */
    private fun createBackendOrWait(): DirectDisplayAudioBackend? {
        synchronized(lock) {
            while (!startRequested && !closed && terminalFailure == null) {
                try {
                    lock.wait()
                } catch (_: InterruptedException) {
                    if (!closed && terminalFailure == null) {
                        Thread.currentThread().interrupt()
                        return null
                    }
                }
            }
            if (closed || terminalFailure != null) {
                return null
            }
        }
        return try {
            backendFactory.create()
        } catch (failure: Throwable) {
            if (failure is VirtualMachineError || failure is ThreadDeath) {
                throw failure
            }
            throw if (failure is DirectDisplayAudioBackendException) {
                failure
            } else {
                DirectDisplayAudioBackendException(
                    DirectDisplayAudioFailureReason.BACKEND_INITIALIZATION,
                    failure,
                )
            }
        }
    }

    /** Wait for one block and atomically transfer it to worker ownership. */
    private fun awaitBlock(): WorkerBlock? =
        synchronized(lock) {
            while (queuedBlocks.isEmpty() && !closed && terminalFailure == null) {
                try {
                    lock.wait()
                } catch (_: InterruptedException) {
                    if (!closed && terminalFailure == null) {
                        Thread.currentThread().interrupt()
                        return@synchronized null
                    }
                }
            }
            if (closed || terminalFailure != null) {
                null
            } else {
                val block = queuedBlocks.removeFirst()
                inFlightBlock = block
                val shouldReanchor = reanchorBeforeNextWrite
                if (shouldReanchor) {
                    reanchorBeforeNextWrite = false
                }
                WorkerBlock(block, shouldReanchor)
            }
        }

    /**
     * Execute the required blocking short-write loop for one complete block.
     *
     * @return Whether every sample was written before shutdown.
     */
    private fun writeCompleteBlock(
        activeBackend: DirectDisplayAudioBackend,
        pcm: ShortArray,
    ): Boolean {
        var offset = 0
        while (offset < pcm.size) {
            if (isStopping()) {
                return false
            }
            val remaining = pcm.size - offset
            val written =
                try {
                    activeBackend.write(pcm, offset, remaining)
                } catch (failure: Throwable) {
                    throw classifyPlaybackFailure(failure)
                }
            if (written !in 1..remaining) {
                throw DirectDisplayAudioBackendException(
                    DirectDisplayAudioFailureReason.PLAYBACK,
                    IllegalStateException(
                        "AudioTrack write returned $written for $remaining samples",
                    ),
                )
            }
            offset += written
        }
        return true
    }

    /** Convert an ordinary backend operation failure to the stable playback category. */
    private fun classifyPlaybackFailure(failure: Throwable): Throwable {
        if (
            failure is VirtualMachineError ||
            failure is ThreadDeath ||
            failure is DirectDisplayAudioBackendException
        ) {
            return failure
        }
        return DirectDisplayAudioBackendException(
            DirectDisplayAudioFailureReason.PLAYBACK,
            failure,
        )
    }

    /** Enter terminal state once and publish the classified failure. */
    private fun handleWorkerFailure(failure: Throwable) {
        val classified =
            if (failure is DirectDisplayAudioBackendException) {
                DirectDisplayAudioFailure(failure.reason, failure.cause)
            } else {
                DirectDisplayAudioFailure(
                    DirectDisplayAudioFailureReason.WORKER,
                    failure,
                )
            }
        val won =
            synchronized(lock) {
                if (closed || terminalFailure != null) {
                    false
                } else {
                    terminalFailure = classified
                    discardQueuedLocked()
                    lock.notifyAll()
                    true
                }
            }
        if (won) {
            dispatch {
                val stillFailed =
                    synchronized(lock) {
                        !closed && terminalFailure === classified
                    }
                if (stillFailed) {
                    listener.onTerminalFailure(classified)
                }
            }
        }
    }

    /** Publish backend readiness once unless close or failure wins the callback race. */
    private fun reportPlaybackReady() {
        val shouldDispatch =
            synchronized(lock) {
                if (closed || terminalFailure != null || playbackReadyReported) {
                    false
                } else {
                    playbackReadyReported = true
                    true
                }
            }
        if (shouldDispatch) {
            dispatch {
                val stillReady =
                    synchronized(lock) {
                        !closed && terminalFailure == null && playbackReadyReported
                    }
                if (stillReady) {
                    listener.onPlaybackReady()
                }
            }
        }
    }

    /** Overwrite and release accounting for the sole worker-owned block after its final use. */
    private fun releaseInFlight(block: OwnedPcmBlock) {
        block.clear()
        synchronized(lock) {
            if (inFlightBlock === block) {
                inFlightBlock = null
                ownedBlockCount--
                check(ownedBlockCount >= 0) {
                    "audio ownership accounting became negative"
                }
                lock.notifyAll()
            }
        }
    }

    /** Overwrite and remove every waiting block without touching the in-progress write. */
    private fun discardQueuedLocked() {
        while (queuedBlocks.isNotEmpty()) {
            queuedBlocks.removeFirst().clear()
            ownedBlockCount--
        }
        check(ownedBlockCount >= 0) {
            "audio ownership accounting became negative"
        }
    }

    /** Return whether shutdown or failure forbids another backend operation. */
    private fun isStopping(): Boolean =
        synchronized(lock) {
            closed || terminalFailure != null
        }

    /** Dispatch one contained lifecycle callback. */
    private fun dispatch(callback: () -> Unit) {
        try {
            callbackExecutor.execute {
                try {
                    callback()
                } catch (failure: Throwable) {
                    if (failure is VirtualMachineError || failure is ThreadDeath) {
                        throw failure
                    }
                }
            }
        } catch (failure: Throwable) {
            if (failure is VirtualMachineError || failure is ThreadDeath) {
                throw failure
            }
            // A failed caller-owned executor is a terminal callback consumer.
        }
    }

    /** One block selected by the worker and its discontinuity action. */
    private data class WorkerBlock(
        val block: OwnedPcmBlock,
        val reanchorBeforeWrite: Boolean,
    )

    /** One timeline-identified PCM array owned by the queue or sole worker. */
    private class OwnedPcmBlock(
        val pcm: ShortArray,
        val firstPcmSampleIndex: Long,
    ) {
        /** Overwrite every sample before releasing final ownership. */
        fun clear() {
            pcm.fill(0)
        }
    }

    /** Overwrite one caller-transferred PCM array before releasing final ownership. */
    private fun clearPcm(pcm: ShortArray) {
        pcm.fill(0)
    }

    private companion object {
        const val DEFAULT_CLOSE_WAIT_MILLIS = 2_000L

        /** Return whether one Java-representable u64 timeline index is block-aligned. */
        fun isValidPcmSampleIndex(firstPcmSampleIndex: Long): Boolean =
            firstPcmSampleIndex >= 0L &&
                firstPcmSampleIndex % DirectDisplayAudioProfile.FRAMES_PER_BLOCK == 0L

        /** Advance without signed overflow; `null` means no Java-representable successor. */
        fun nextPcmSampleIndex(firstPcmSampleIndex: Long): Long? =
            if (firstPcmSampleIndex <= Long.MAX_VALUE - DirectDisplayAudioProfile.FRAMES_PER_BLOCK) {
                firstPcmSampleIndex + DirectDisplayAudioProfile.FRAMES_PER_BLOCK
            } else {
                null
            }
    }
}

/** Creates the sole named daemon playback worker. */
private class DirectDisplayAudioThreadFactory : ThreadFactory {
    override fun newThread(runnable: Runnable): Thread =
        Thread(runnable, "Artemis-DirectDisplay-Audio").apply {
            isDaemon = true
        }
}
