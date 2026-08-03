package com.limelight.nvstream.quic.audio

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Collections
import java.util.IdentityHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/** JVM coverage for the Android-independent direct-display audio pipeline. */
class DirectDisplayAudioPipelineTest {
    @Test
    fun fixedProfileIsExactlyTwentyMillisecondsOfStereoPcm16() {
        assertEquals(48_000, DirectDisplayAudioProfile.SAMPLE_RATE_HZ)
        assertEquals(2, DirectDisplayAudioProfile.CHANNEL_COUNT)
        assertEquals(960, DirectDisplayAudioProfile.FRAMES_PER_BLOCK)
        assertEquals(1_920, DirectDisplayAudioProfile.SAMPLES_PER_BLOCK)
        assertEquals(3_840, DirectDisplayAudioProfile.BYTES_PER_BLOCK)
        assertEquals(20, DirectDisplayAudioProfile.BLOCK_DURATION_MILLIS)
        assertEquals(2, DirectDisplayAudioProfile.MAXIMUM_OWNED_BLOCKS)
    }

    @Test
    fun startIsIdempotentAndReadinessFollowsBackendCreation() {
        val listener = RecordingListener()
        val backend = FakeBackend()
        val factory = FakeBackendFactory(backend)
        val pipeline = pipeline(factory, listener)
        try {
            assertEquals(DirectDisplayAudioStartResult.STARTED, pipeline.start())
            assertEquals(DirectDisplayAudioStartResult.UNCHANGED, pipeline.start())
            listener.awaitReady()
            assertEquals(1, listener.readyCount.get())
            assertEquals(1, factory.createCount.get())
        } finally {
            pipeline.close()
        }
        assertTrue(backend.closed.await(2, TimeUnit.SECONDS))
        assertEquals(1, backend.closeCount.get())
        assertTrue(pipeline.isShutdownComplete)
    }

    @Test
    fun submissionRequiresStartAndOneExactPcmBlock() {
        val pipeline = pipeline(FakeBackendFactory(FakeBackend()))
        val valid = block(1)
        val short = ShortArray(DirectDisplayAudioProfile.SAMPLES_PER_BLOCK - 1) { 2 }
        val long = ShortArray(DirectDisplayAudioProfile.SAMPLES_PER_BLOCK + 1) { 3 }
        try {
            assertEquals(
                DirectDisplayAudioSubmitResult.NOT_STARTED,
                pipeline.submitPcmBlock(valid),
            )
            assertCleared(valid)
            assertEquals(DirectDisplayAudioStartResult.STARTED, pipeline.start())
            assertEquals(
                DirectDisplayAudioSubmitResult.INVALID_BLOCK,
                pipeline.submitPcmBlock(ShortArray(0)),
            )
            assertEquals(
                DirectDisplayAudioSubmitResult.INVALID_BLOCK,
                pipeline.submitPcmBlock(short),
            )
            assertEquals(
                DirectDisplayAudioSubmitResult.INVALID_BLOCK,
                pipeline.submitPcmBlock(long),
            )
            assertCleared(short)
            assertCleared(long)
        } finally {
            pipeline.close()
        }
        assertEquals(DirectDisplayAudioStartResult.CLOSED, pipeline.start())
        val afterClose = block(4)
        assertEquals(
            DirectDisplayAudioSubmitResult.CLOSED,
            pipeline.submitPcmBlock(afterClose),
        )
        assertCleared(afterClose)
    }

    @Test
    fun workerCompletesShortWritesBeforeClearingFinalOwnership() {
        val backend = FakeBackend(maximumSamplesPerWrite = 311)
        val pipeline = pipeline(FakeBackendFactory(backend))
        val pcm =
            ShortArray(DirectDisplayAudioProfile.SAMPLES_PER_BLOCK) { index ->
                index.toShort()
            }
        try {
            pipeline.start()
            assertEquals(
                DirectDisplayAudioSubmitResult.ACCEPTED,
                pipeline.submitPcmBlock(pcm),
            )
            assertTrue(backend.completeWrites.await(2, TimeUnit.SECONDS))
            val calls = backend.snapshotCalls()
            assertEquals(listOf(0, 311, 622, 933, 1_244, 1_555, 1_866), calls.map { it.offset })
            assertEquals(listOf(311, 311, 311, 311, 311, 311, 54), calls.map { it.result })
            for (call in calls) {
                assertEquals(call.offset.toShort(), call.firstSample)
                assertEquals(
                    DirectDisplayAudioProfile.SAMPLES_PER_BLOCK - call.offset,
                    call.requestedLength,
                )
            }
        } finally {
            pipeline.close()
        }
        assertCleared(pcm)
    }

    @Test
    fun overflowDropsOldestWaitingBlockAndReanchorsBeforeNewest() {
        val releaseFirstWrite = CountDownLatch(1)
        val backend = FakeBackend(firstWriteGate = releaseFirstWrite)
        val pipeline = pipeline(FakeBackendFactory(backend))
        val first = block(1)
        val displaced = block(2)
        val newest = block(3)
        try {
            pipeline.start()
            assertEquals(
                DirectDisplayAudioSubmitResult.ACCEPTED,
                pipeline.submitPcmBlock(first),
            )
            assertTrue(backend.firstWriteStarted.await(2, TimeUnit.SECONDS))
            assertEquals(
                DirectDisplayAudioSubmitResult.ACCEPTED,
                pipeline.submitPcmBlock(displaced),
            )
            assertEquals(
                DirectDisplayAudioSubmitResult.ACCEPTED_AFTER_REANCHOR,
                pipeline.submitPcmBlock(newest),
            )
            assertCleared(displaced)
            assertFalse(first.all { it == 0.toShort() })
            assertFalse(newest.all { it == 0.toShort() })

            releaseFirstWrite.countDown()
            assertTrue(backend.twoCompleteWrites.await(2, TimeUnit.SECONDS))
            assertEquals(listOf("write:1", "reanchor", "write:3"), backend.snapshotEvents())
            assertEquals(1, backend.reanchorCount.get())
            assertFalse(backend.snapshotCalls().any { it.firstSample == 2.toShort() })
        } finally {
            releaseFirstWrite.countDown()
            pipeline.close()
        }
        assertCleared(first)
        assertCleared(newest)
    }

    @Test
    fun sessionReplacementClearsWaitingPredecessorAndReanchorsSuccessor() {
        val releaseFirstWrite = CountDownLatch(1)
        val backend = FakeBackend(firstWriteGate = releaseFirstWrite)
        val pipeline = pipeline(FakeBackendFactory(backend))
        val inFlightPredecessor = block(1)
        val waitingPredecessor = block(2)
        val successor = block(3)
        try {
            assertEquals(
                DirectDisplayAudioReplacementResult.NOT_STARTED,
                pipeline.resetForSessionReplacement(),
            )
            pipeline.start()
            pipeline.submitPcmBlock(inFlightPredecessor, 0L)
            assertTrue(backend.firstWriteStarted.await(2, TimeUnit.SECONDS))
            pipeline.submitPcmBlock(waitingPredecessor, 960L)

            assertEquals(
                DirectDisplayAudioReplacementResult.RESET,
                pipeline.resetForSessionReplacement(),
            )
            assertCleared(waitingPredecessor)
            assertEquals(
                DirectDisplayAudioSubmitResult.ACCEPTED,
                pipeline.submitPcmBlock(successor, 0L),
            )

            releaseFirstWrite.countDown()
            assertTrue(backend.twoCompleteWrites.await(2, TimeUnit.SECONDS))
            assertEquals(
                listOf("write:1", "reanchor", "write:3"),
                backend.snapshotEvents(),
            )
            assertEquals(1, backend.reanchorCount.get())
        } finally {
            releaseFirstWrite.countDown()
            pipeline.close()
        }
        assertCleared(inFlightPredecessor)
        assertCleared(successor)
        assertEquals(
            DirectDisplayAudioReplacementResult.CLOSED,
            pipeline.resetForSessionReplacement(),
        )
    }

    @Test
    fun contiguousTimelineWritesWithoutReanchor() {
        val backend = FakeBackend()
        val pipeline = pipeline(FakeBackendFactory(backend))
        val first = block(1)
        val second = block(2)
        try {
            pipeline.start()
            assertEquals(
                DirectDisplayAudioSubmitResult.ACCEPTED,
                pipeline.submitPcmBlock(first, 0L),
            )
            assertTrue(backend.completeWrites.await(2, TimeUnit.SECONDS))
            assertEquals(
                DirectDisplayAudioSubmitResult.ACCEPTED,
                pipeline.submitPcmBlock(second, 960L),
            )
            assertTrue(backend.twoCompleteWrites.await(2, TimeUnit.SECONDS))
            assertEquals(listOf("write:1", "write:2"), backend.snapshotEvents())
            assertEquals(0, backend.reanchorCount.get())
        } finally {
            pipeline.close()
        }
        assertCleared(first)
        assertCleared(second)
    }

    @Test
    fun timelineGapReanchorsImmediatelyBeforeFreshBlock() {
        val backend = FakeBackend()
        val pipeline = pipeline(FakeBackendFactory(backend))
        val first = block(1)
        val fresh = block(3)
        try {
            pipeline.start()
            assertEquals(
                DirectDisplayAudioSubmitResult.ACCEPTED,
                pipeline.submitPcmBlock(first, 0L),
            )
            assertTrue(backend.completeWrites.await(2, TimeUnit.SECONDS))
            assertEquals(
                DirectDisplayAudioSubmitResult.ACCEPTED,
                pipeline.submitPcmBlock(fresh, 1_920L),
            )
            assertTrue(backend.twoCompleteWrites.await(2, TimeUnit.SECONDS))
            assertEquals(
                listOf("write:1", "reanchor", "write:3"),
                backend.snapshotEvents(),
            )
            assertEquals(1, backend.reanchorCount.get())
        } finally {
            pipeline.close()
        }
        assertCleared(first)
        assertCleared(fresh)
    }

    @Test
    fun timelineValidationAndLongBoundaryNeverWrapSignedArithmetic() {
        val backend = FakeBackend()
        val pipeline = pipeline(FakeBackendFactory(backend))
        val negative = block(4)
        val unaligned = block(5)
        val boundary = block(6)
        val restarted = block(7)
        val lastAligned =
            Long.MAX_VALUE - Long.MAX_VALUE % DirectDisplayAudioProfile.FRAMES_PER_BLOCK
        try {
            pipeline.start()
            assertEquals(
                DirectDisplayAudioSubmitResult.INVALID_BLOCK,
                pipeline.submitPcmBlock(negative, -960L),
            )
            assertEquals(
                DirectDisplayAudioSubmitResult.INVALID_BLOCK,
                pipeline.submitPcmBlock(unaligned, 1L),
            )
            assertCleared(negative)
            assertCleared(unaligned)

            assertEquals(
                DirectDisplayAudioSubmitResult.ACCEPTED,
                pipeline.submitPcmBlock(boundary, lastAligned),
            )
            assertTrue(backend.completeWrites.await(2, TimeUnit.SECONDS))
            assertEquals(
                DirectDisplayAudioSubmitResult.ACCEPTED,
                pipeline.submitPcmBlock(restarted, 0L),
            )
            assertTrue(backend.twoCompleteWrites.await(2, TimeUnit.SECONDS))
            assertEquals(1, backend.reanchorCount.get())
        } finally {
            pipeline.close()
        }
        assertCleared(boundary)
        assertCleared(restarted)
    }

    @Test
    fun boundedCloseClearsWaitingBlockButDefersInFlightClearUntilWriteReturns() {
        val releaseFirstWrite = CountDownLatch(1)
        val backend =
            FakeBackend(
                firstWriteGate = releaseFirstWrite,
                ignoreInterruptsWhileBlocked = true,
            )
        val pipeline =
            DirectDisplayAudioPipeline(
                Executor(Runnable::run),
                RecordingListener(),
                FakeBackendFactory(backend),
                closeWaitMillis = 25L,
            )
        val inFlight = block(6)
        val waiting = block(7)
        pipeline.start()
        assertEquals(
            DirectDisplayAudioSubmitResult.ACCEPTED,
            pipeline.submitPcmBlock(inFlight),
        )
        assertTrue(backend.firstWriteStarted.await(2, TimeUnit.SECONDS))
        assertEquals(
            DirectDisplayAudioSubmitResult.ACCEPTED,
            pipeline.submitPcmBlock(waiting),
        )

        val closeStarted = System.nanoTime()
        pipeline.close()
        val closeMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - closeStarted)

        assertTrue("close exceeded its bounded wait: $closeMillis ms", closeMillis < 1_000L)
        assertFalse(pipeline.isShutdownComplete)
        assertCleared(waiting)
        assertFalse(inFlight.all { it == 0.toShort() })

        releaseFirstWrite.countDown()
        awaitCondition {
            pipeline.isShutdownComplete && inFlight.all { it == 0.toShort() }
        }
        assertEquals(1, backend.closeCount.get())
        pipeline.close()
    }

    @Test
    fun zeroOrOversizedWriteResultFailsPlaybackAndReleasesBackend() {
        for (result in listOf(0, DirectDisplayAudioProfile.SAMPLES_PER_BLOCK + 1)) {
            val listener = RecordingListener()
            val backend = FakeBackend(forcedWriteResult = result)
            val pipeline = pipeline(FakeBackendFactory(backend), listener)
            val failedBlock = block(4)
            try {
                pipeline.start()
                assertEquals(
                    DirectDisplayAudioSubmitResult.ACCEPTED,
                    pipeline.submitPcmBlock(failedBlock),
                )
                listener.awaitFailure()
                assertEquals(
                    DirectDisplayAudioFailureReason.PLAYBACK,
                    listener.failures.single().reason,
                )
                assertEquals(
                    DirectDisplayAudioStartResult.PLAYBACK_FAILED,
                    pipeline.start(),
                )
                val rejectedAfterFailure = block(5)
                assertEquals(
                    DirectDisplayAudioSubmitResult.PLAYBACK_FAILED,
                    pipeline.submitPcmBlock(rejectedAfterFailure),
                )
                assertCleared(rejectedAfterFailure)
                assertTrue(backend.closed.await(2, TimeUnit.SECONDS))
            } finally {
                pipeline.close()
            }
            assertCleared(failedBlock)
        }
    }

    @Test
    fun reanchorFailureIsTerminalPlaybackFailure() {
        val releaseFirstWrite = CountDownLatch(1)
        val listener = RecordingListener()
        val backend =
            FakeBackend(
                firstWriteGate = releaseFirstWrite,
                reanchorFailure = IllegalStateException("flush failed"),
            )
        val pipeline = pipeline(FakeBackendFactory(backend), listener)
        try {
            pipeline.start()
            pipeline.submitPcmBlock(block(1))
            assertTrue(backend.firstWriteStarted.await(2, TimeUnit.SECONDS))
            pipeline.submitPcmBlock(block(2))
            pipeline.submitPcmBlock(block(3))
            releaseFirstWrite.countDown()
            listener.awaitFailure()
            assertEquals(
                DirectDisplayAudioFailureReason.PLAYBACK,
                listener.failures.single().reason,
            )
            assertTrue(listener.failures.single().cause is IllegalStateException)
        } finally {
            releaseFirstWrite.countDown()
            pipeline.close()
        }
    }

    @Test
    fun backendInitializationFailureIsClassifiedAndCloseRemainsIdempotent() {
        val listener = RecordingListener()
        val factory =
            FakeBackendFactory(
                failure = IllegalArgumentException("no track"),
            )
        val pipeline = pipeline(factory, listener)
        assertEquals(DirectDisplayAudioStartResult.STARTED, pipeline.start())
        listener.awaitFailure()
        assertEquals(
            DirectDisplayAudioFailureReason.BACKEND_INITIALIZATION,
            listener.failures.single().reason,
        )
        assertTrue(listener.failures.single().cause is IllegalArgumentException)
        pipeline.close()
        pipeline.close()
        assertTrue(pipeline.isShutdownComplete)
        assertEquals(1, factory.createCount.get())
    }

    @Test
    fun closeBeforeStartNeverCreatesBackendAndRestoresInterruptStatus() {
        val factory = FakeBackendFactory(FakeBackend())
        val pipeline = pipeline(factory)
        Thread.currentThread().interrupt()
        pipeline.close()
        assertTrue(Thread.currentThread().isInterrupted)
        assertTrue(Thread.interrupted())
        assertEquals(0, factory.createCount.get())
        assertTrue(pipeline.isShutdownComplete)
    }

    @Test
    fun listenerAndExecutorFailuresCannotCorruptPlaybackOwnership() {
        val backend = FakeBackend()
        val listener =
            object : DirectDisplayAudioListener {
                override fun onPlaybackReady(): Unit = throw IllegalStateException("listener rejected readiness")

                override fun onTerminalFailure(failure: DirectDisplayAudioFailure): Unit =
                    throw IllegalStateException("listener rejected failure")
            }
        val rejectingExecutor = Executor { throw IllegalStateException("executor rejected") }
        val pipeline =
            DirectDisplayAudioPipeline(
                rejectingExecutor,
                listener,
                FakeBackendFactory(backend),
            )
        try {
            pipeline.start()
            assertEquals(
                DirectDisplayAudioSubmitResult.ACCEPTED,
                pipeline.submitPcmBlock(block(8)),
            )
            assertTrue(backend.completeWrites.await(2, TimeUnit.SECONDS))
        } finally {
            pipeline.close()
        }
        assertEquals(1, backend.closeCount.get())
    }

    /** Create a pipeline with direct callbacks for deterministic tests. */
    private fun pipeline(
        factory: FakeBackendFactory,
        listener: RecordingListener = RecordingListener(),
    ): DirectDisplayAudioPipeline =
        DirectDisplayAudioPipeline(
            Executor(Runnable::run),
            listener,
            factory,
        )

    /** Submit at timeline zero for tests unrelated to continuity. */
    private fun DirectDisplayAudioPipeline.submitPcmBlock(pcm: ShortArray): DirectDisplayAudioSubmitResult = submitPcmBlock(pcm, 0L)

    /** Create one marker-filled valid PCM block. */
    private fun block(marker: Int): ShortArray = ShortArray(DirectDisplayAudioProfile.SAMPLES_PER_BLOCK) { marker.toShort() }

    /** Assert that final pipeline ownership overwrote every sample. */
    private fun assertCleared(pcm: ShortArray) {
        assertTrue(pcm.all { it == 0.toShort() })
    }

    /** Wait briefly for one asynchronous ownership transition. */
    private fun awaitCondition(condition: () -> Boolean) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2)
        while (!condition() && System.nanoTime() < deadline) {
            Thread.yield()
        }
        assertTrue(condition())
    }

    /** Captures one backend write call. */
    private data class WriteCall(
        val firstSample: Short,
        val offset: Int,
        val requestedLength: Int,
        val result: Int,
    )

    /** Deterministic fake for blocking, short-write, overflow, and failure coverage. */
    private class FakeBackend(
        private val maximumSamplesPerWrite: Int = Int.MAX_VALUE,
        private val forcedWriteResult: Int? = null,
        private val firstWriteGate: CountDownLatch? = null,
        private val ignoreInterruptsWhileBlocked: Boolean = false,
        private val reanchorFailure: Throwable? = null,
    ) : DirectDisplayAudioBackend {
        val firstWriteStarted = CountDownLatch(1)
        val completeWrites = CountDownLatch(1)
        val twoCompleteWrites = CountDownLatch(2)
        val closed = CountDownLatch(1)
        val closeCount = AtomicInteger()
        val reanchorCount = AtomicInteger()

        private val calls = Collections.synchronizedList(ArrayList<WriteCall>())
        private val events = Collections.synchronizedList(ArrayList<String>())
        private val completedSamplesByBlock = IdentityHashMap<ShortArray, Int>()
        private val writeInvocation = AtomicInteger()

        override fun write(
            pcm: ShortArray,
            offset: Int,
            length: Int,
        ): Int {
            val invocation = writeInvocation.incrementAndGet()
            val marker = pcm[0]
            val result = forcedWriteResult ?: minOf(length, maximumSamplesPerWrite)
            calls.add(WriteCall(pcm[offset], offset, length, result))
            if (offset == 0) {
                events.add("write:$marker")
            }
            if (invocation == 1) {
                firstWriteStarted.countDown()
                awaitFirstWriteGate()
            }
            if (result in 1..length) {
                synchronized(completedSamplesByBlock) {
                    val completed = (completedSamplesByBlock[pcm] ?: 0) + result
                    completedSamplesByBlock[pcm] = completed
                    if (completed == DirectDisplayAudioProfile.SAMPLES_PER_BLOCK) {
                        completeWrites.countDown()
                        twoCompleteWrites.countDown()
                    }
                }
            }
            return result
        }

        /** Model either an interruptible AudioTrack call or one stuck in vendor code. */
        private fun awaitFirstWriteGate() {
            val gate = firstWriteGate ?: return
            while (gate.count != 0L) {
                try {
                    gate.await()
                } catch (failure: InterruptedException) {
                    if (!ignoreInterruptsWhileBlocked) {
                        throw failure
                    }
                }
            }
        }

        override fun reanchor() {
            reanchorCount.incrementAndGet()
            events.add("reanchor")
            reanchorFailure?.let { throw it }
        }

        override fun close() {
            closeCount.incrementAndGet()
            closed.countDown()
        }

        fun snapshotCalls(): List<WriteCall> = synchronized(calls) { calls.toList() }

        fun snapshotEvents(): List<String> = synchronized(events) { events.toList() }
    }

    /** Counts backend creation and optionally fails it. */
    private class FakeBackendFactory(
        private val backend: FakeBackend? = null,
        private val failure: Throwable? = null,
    ) : DirectDisplayAudioBackendFactory {
        val createCount = AtomicInteger()

        override fun create(): DirectDisplayAudioBackend {
            createCount.incrementAndGet()
            failure?.let { throw it }
            return backend ?: throw AssertionError("fake backend was not supplied")
        }
    }

    /** Thread-safe lifecycle recorder. */
    private class RecordingListener : DirectDisplayAudioListener {
        val readyCount = AtomicInteger()
        val failures = Collections.synchronizedList(ArrayList<DirectDisplayAudioFailure>())
        private val ready = CountDownLatch(1)
        private val failed = CountDownLatch(1)

        override fun onPlaybackReady() {
            readyCount.incrementAndGet()
            ready.countDown()
        }

        override fun onTerminalFailure(failure: DirectDisplayAudioFailure) {
            failures.add(failure)
            failed.countDown()
        }

        fun awaitReady() {
            assertTrue(ready.await(2, TimeUnit.SECONDS))
        }

        fun awaitFailure() {
            assertTrue(failed.await(2, TimeUnit.SECONDS))
        }
    }
}
