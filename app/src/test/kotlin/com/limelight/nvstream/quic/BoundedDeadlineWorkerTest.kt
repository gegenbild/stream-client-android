package com.limelight.nvstream.quic

import java.util.concurrent.CountDownLatch
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.Executor
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Exercises every terminal path of the Kotlin Client Proof scheduler without Android Keystore.
 */
class BoundedDeadlineWorkerTest {
    /**
     * Verifies successful delivery, generation stamping, callback ownership, and input clearing.
     */
    @Test
    fun successUsesCallbackExecutorAndClearsInputs() {
        val worker = BoundedDeadlineWorker(2, 1_000)
        val callbacks = namedSingleThreadExecutor("proof-callback")
        val sensitive = byteArrayOf(1, 2, 3, 4)
        val completion = AtomicReference<ClientProofCompletion>()
        val callbackThread = AtomicReference<String>()
        val delivered = CountDownLatch(1)
        try {
            worker.submit(
                0xfedcba9876543210UL.toLong(),
                ClientProofKind.STREAMING,
                callbacks,
                {
                    completion.set(it)
                    callbackThread.set(Thread.currentThread().name)
                    delivered.countDown()
                },
                arrayOf(sensitive),
            ) {
                byteArrayOf(9, 8, 7)
            }

            assertTrue(delivered.await(5, TimeUnit.SECONDS))
            val success = completion.get() as ClientProofCompletion.Success
            assertEquals(0xfedcba9876543210UL.toLong(), success.generation)
            assertEquals(ClientProofKind.STREAMING, success.kind)
            assertArrayEquals(byteArrayOf(9, 8, 7), success.getPayload())
            assertEquals("proof-callback", callbackThread.get())
            assertTrue(waitUntilCleared(sensitive))
            success.close()
            assertTrue(runCatching { success.getPayload() }.isFailure)
        } finally {
            worker.close()
            callbacks.shutdownNow()
        }
    }

    /**
     * Verifies that the configured bound includes both running and queued operations.
     */
    @Test
    fun rejectsNinthEquivalentRequestWhenOutstandingLimitIsReached() {
        val worker = BoundedDeadlineWorker(2, 5_000)
        val releaseFirst = CountDownLatch(1)
        val firstStarted = CountDownLatch(1)
        val rejected = AtomicReference<ClientProofCompletion>()
        val rejectedInput = byteArrayOf(5, 6)
        try {
            worker.submit(
                1,
                ClientProofKind.PAIRING,
                DIRECT_EXECUTOR,
                {},
                arrayOf(byteArrayOf(1)),
            ) {
                firstStarted.countDown()
                releaseFirst.await(5, TimeUnit.SECONDS)
                byteArrayOf(1)
            }
            assertTrue(firstStarted.await(5, TimeUnit.SECONDS))
            worker.submit(
                2,
                ClientProofKind.PAIRING,
                DIRECT_EXECUTOR,
                {},
                arrayOf(byteArrayOf(2)),
            ) {
                byteArrayOf(2)
            }
            worker.submit(
                3,
                ClientProofKind.PAIRING,
                DIRECT_EXECUTOR,
                { rejected.set(it) },
                arrayOf(rejectedInput),
            ) {
                byteArrayOf(3)
            }

            val completion = rejected.get() as ClientProofCompletion.Rejected
            assertEquals(
                ClientProofCompletion.RejectionReason.QUEUE_FULL,
                completion.reason,
            )
            assertArrayEquals(byteArrayOf(0, 0), rejectedInput)
        } finally {
            releaseFirst.countDown()
            worker.close()
        }
    }

    /**
     * Verifies that queue wait consumes the deadline and expired queued work never executes.
     */
    @Test
    fun queuedDeadlineStartsAtSubmission() {
        val worker = BoundedDeadlineWorker(2, 100)
        val releaseFirst = CountDownLatch(1)
        val firstStarted = CountDownLatch(1)
        val queuedExecuted = AtomicBoolean(false)
        val queuedCompletion = AtomicReference<ClientProofCompletion>()
        val queuedDelivered = CountDownLatch(1)
        try {
            worker.submit(
                1,
                ClientProofKind.STREAMING,
                DIRECT_EXECUTOR,
                {},
                arrayOf(byteArrayOf(1)),
            ) {
                firstStarted.countDown()
                releaseFirst.await(5, TimeUnit.SECONDS)
                byteArrayOf(1)
            }
            assertTrue(firstStarted.await(5, TimeUnit.SECONDS))
            worker.submit(
                2,
                ClientProofKind.STREAMING,
                DIRECT_EXECUTOR,
                {
                    queuedCompletion.set(it)
                    queuedDelivered.countDown()
                },
                arrayOf(byteArrayOf(2)),
            ) {
                queuedExecuted.set(true)
                byteArrayOf(2)
            }

            assertTrue(queuedDelivered.await(5, TimeUnit.SECONDS))
            assertTrue(queuedCompletion.get() is ClientProofCompletion.TimedOut)
            releaseFirst.countDown()
            assertFalse(queuedExecuted.get())
        } finally {
            releaseFirst.countDown()
            worker.close()
        }
    }

    /**
     * Verifies that a timed-out provider call is not interrupted and cannot deliver late success.
     */
    @Test
    fun runningTimeoutIsExactlyOnceAndDoesNotInterruptProvider() {
        val worker = BoundedDeadlineWorker(1, 100)
        val release = CountDownLatch(1)
        val started = CountDownLatch(1)
        val returned = CountDownLatch(1)
        val delivered = CountDownLatch(1)
        val callbackCount = AtomicInteger()
        val interrupted = AtomicBoolean(false)
        val sensitive = byteArrayOf(7, 7, 7)
        val completion = AtomicReference<ClientProofCompletion>()
        try {
            worker.submit(
                7,
                ClientProofKind.PAIRING,
                DIRECT_EXECUTOR,
                {
                    completion.set(it)
                    callbackCount.incrementAndGet()
                    delivered.countDown()
                },
                arrayOf(sensitive),
            ) {
                started.countDown()
                try {
                    release.await(5, TimeUnit.SECONDS)
                } catch (failure: InterruptedException) {
                    interrupted.set(true)
                    throw failure
                }
                returned.countDown()
                byteArrayOf(4, 5, 6)
            }

            assertTrue(started.await(5, TimeUnit.SECONDS))
            assertTrue(delivered.await(5, TimeUnit.SECONDS))
            assertTrue(completion.get() is ClientProofCompletion.TimedOut)
            assertFalse(interrupted.get())
            release.countDown()
            assertTrue(returned.await(5, TimeUnit.SECONDS))
            assertTrue(waitUntilCleared(sensitive))
            Thread.sleep(150)
            assertEquals(1, callbackCount.get())
            assertFalse(interrupted.get())
        } finally {
            release.countDown()
            worker.close()
        }
    }

    /**
     * Verifies generation cancellation is exact and does not affect a replacement connection.
     */
    @Test
    fun cancelGenerationOnlyCancelsMatchingRequests() {
        val worker = BoundedDeadlineWorker(3, 5_000)
        val release = CountDownLatch(1)
        val started = CountDownLatch(1)
        val cancelledCount = AtomicInteger()
        val replacement = AtomicReference<ClientProofCompletion>()
        val replacementDelivered = CountDownLatch(1)
        try {
            worker.submit(
                41,
                ClientProofKind.STREAMING,
                DIRECT_EXECUTOR,
                {
                    if (it is ClientProofCompletion.Cancelled) {
                        cancelledCount.incrementAndGet()
                    }
                },
                arrayOf(byteArrayOf(1)),
            ) {
                started.countDown()
                release.await(5, TimeUnit.SECONDS)
                byteArrayOf(1)
            }
            assertTrue(started.await(5, TimeUnit.SECONDS))
            worker.submit(
                41,
                ClientProofKind.STREAMING,
                DIRECT_EXECUTOR,
                {
                    if (it is ClientProofCompletion.Cancelled) {
                        cancelledCount.incrementAndGet()
                    }
                },
                arrayOf(byteArrayOf(2)),
            ) {
                byteArrayOf(2)
            }
            worker.submit(
                42,
                ClientProofKind.STREAMING,
                DIRECT_EXECUTOR,
                {
                    replacement.set(it)
                    replacementDelivered.countDown()
                },
                arrayOf(byteArrayOf(3)),
            ) {
                byteArrayOf(3)
            }

            assertEquals(2, worker.cancelGeneration(41))
            assertEquals(2, cancelledCount.get())
            release.countDown()
            assertTrue(replacementDelivered.await(5, TimeUnit.SECONDS))
            val success = replacement.get() as ClientProofCompletion.Success
            success.close()
        } finally {
            release.countDown()
            worker.close()
        }
    }

    /**
     * Verifies exceptions become terminal failures and close rejects all future work.
     */
    @Test
    fun failureAndCloseAreReported() {
        val worker = BoundedDeadlineWorker(1, 1_000)
        val failed = AtomicReference<ClientProofCompletion>()
        val failedLatch = CountDownLatch(1)
        worker.submit(
            1,
            ClientProofKind.PAIRING,
            DIRECT_EXECUTOR,
            {
                failed.set(it)
                failedLatch.countDown()
            },
            arrayOf(byteArrayOf(1)),
        ) {
            throw IllegalStateException("provider failed")
        }
        assertTrue(failedLatch.await(5, TimeUnit.SECONDS))
        val failure = failed.get() as ClientProofCompletion.SigningFailed
        assertEquals("provider failed", failure.cause.message)

        worker.close()
        val closed = AtomicReference<ClientProofCompletion>()
        val closedInput = byteArrayOf(4)
        worker.submit(
            2,
            ClientProofKind.PAIRING,
            DIRECT_EXECUTOR,
            { closed.set(it) },
            arrayOf(closedInput),
        ) {
            byteArrayOf(2)
        }
        val rejection = closed.get() as ClientProofCompletion.Rejected
        assertEquals(ClientProofCompletion.RejectionReason.CLOSED, rejection.reason)
        assertArrayEquals(byteArrayOf(0), closedInput)
        worker.close()
    }

    /**
     * Repeats the running cancel-versus-success race and requires exactly one completion.
     */
    @Test
    fun runningCancelAndSuccessRaceIsExactlyOnce() {
        val worker = BoundedDeadlineWorker(2, 5_000)
        try {
            repeat(200) { iteration ->
                val startRace = CyclicBarrier(3)
                val started = CountDownLatch(1)
                val delivered = CountDownLatch(1)
                val callbackCount = AtomicInteger()
                val completion = AtomicReference<ClientProofCompletion>()
                val sensitive = byteArrayOf(1)
                val submission =
                    worker.submit(
                        iteration.toLong(),
                        ClientProofKind.STREAMING,
                        DIRECT_EXECUTOR,
                        {
                            completion.set(it)
                            callbackCount.incrementAndGet()
                            delivered.countDown()
                        },
                        arrayOf(sensitive),
                    ) {
                        started.countDown()
                        startRace.await(5, TimeUnit.SECONDS)
                        byteArrayOf(1)
                    }
                assertTrue(started.await(5, TimeUnit.SECONDS))
                val canceller =
                    Thread {
                        startRace.await(5, TimeUnit.SECONDS)
                        submission.cancel()
                    }
                canceller.start()
                startRace.await(5, TimeUnit.SECONDS)
                assertTrue(delivered.await(5, TimeUnit.SECONDS))
                canceller.join(5_000)
                assertFalse(canceller.isAlive)
                assertEquals(1, callbackCount.get())
                assertTrue(
                    completion.get() is ClientProofCompletion.Success ||
                        completion.get() is ClientProofCompletion.Cancelled,
                )
                (completion.get() as? ClientProofCompletion.Success)?.close()
                assertTrue(waitUntilCleared(sensitive))
            }
        } finally {
            worker.close()
        }
    }

    /**
     * Verifies a broken callback cannot leak the sole permit or stop later work.
     */
    @Test
    fun callbackFailureDoesNotAffectWorkerAccounting() {
        val worker = BoundedDeadlineWorker(1, 1_000)
        val firstDelivered = CountDownLatch(1)
        val failedCompletion = AtomicReference<ClientProofCompletion.Success>()
        val secondDelivered = CountDownLatch(1)
        val secondCompletion = AtomicReference<ClientProofCompletion>()
        try {
            worker.submit(
                1,
                ClientProofKind.PAIRING,
                DIRECT_EXECUTOR,
                {
                    failedCompletion.set(it as ClientProofCompletion.Success)
                    firstDelivered.countDown()
                    throw IllegalStateException("connection callback failed")
                },
                arrayOf(byteArrayOf(1)),
            ) {
                byteArrayOf(1)
            }
            assertTrue(firstDelivered.await(5, TimeUnit.SECONDS))
            assertTrue(waitUntilDestroyed(failedCompletion.get()))
            worker.submit(
                2,
                ClientProofKind.PAIRING,
                DIRECT_EXECUTOR,
                {
                    secondCompletion.set(it)
                    secondDelivered.countDown()
                },
                arrayOf(byteArrayOf(2)),
            ) {
                byteArrayOf(2)
            }
            assertTrue(secondDelivered.await(5, TimeUnit.SECONDS))
            val success = secondCompletion.get() as ClientProofCompletion.Success
            success.close()
        } finally {
            worker.close()
        }
    }

    private fun namedSingleThreadExecutor(name: String): ExecutorService =
        Executors.newSingleThreadExecutor { runnable -> Thread(runnable, name) }

    private fun waitUntilCleared(value: ByteArray): Boolean {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (System.nanoTime() - deadline < 0) {
            if (value.all { it == 0.toByte() }) {
                return true
            }
            Thread.yield()
        }
        return false
    }

    private fun waitUntilDestroyed(completion: ClientProofCompletion.Success): Boolean {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (System.nanoTime() - deadline < 0) {
            if (runCatching { completion.getPayload() }.isFailure) {
                return true
            }
            Thread.yield()
        }
        return false
    }

    private companion object {
        val DIRECT_EXECUTOR = Executor { runnable -> runnable.run() }
    }
}
