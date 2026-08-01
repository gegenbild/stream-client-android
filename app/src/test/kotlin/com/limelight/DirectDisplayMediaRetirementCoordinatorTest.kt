package com.limelight

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** JVM coverage for bounded, Activity-independent media retirement. */
class DirectDisplayMediaRetirementCoordinatorTest {
    @Test
    fun audioAndVideoRetireInParallelAfterCallerReturns() {
        val coordinator = DirectDisplayMediaRetirementCoordinator()
        val audioStarted = CountDownLatch(1)
        val videoStarted = CountDownLatch(1)
        val releaseAudio = CountDownLatch(1)
        val releaseVideo = CountDownLatch(1)
        val audioComplete = AtomicBoolean()
        val videoComplete = AtomicBoolean()
        val audioThread = AtomicReference<String>()
        val videoThread = AtomicReference<String>()
        val completed = CountDownLatch(1)
        try {
            val startedNanos = System.nanoTime()
            coordinator.retire(
                listOf(
                    retirementTarget(
                        "AudioTrack",
                        audioStarted,
                        releaseAudio,
                        audioComplete,
                        audioThread,
                    ),
                    retirementTarget(
                        "MediaCodec",
                        videoStarted,
                        releaseVideo,
                        videoComplete,
                        videoThread,
                    ),
                ),
                completed::countDown,
            )
            val elapsedMillis =
                TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startedNanos)

            assertTrue("retire blocked its caller for $elapsedMillis ms", elapsedMillis < 1_000L)
            assertTrue(audioStarted.await(2, TimeUnit.SECONDS))
            assertTrue(videoStarted.await(2, TimeUnit.SECONDS))
            assertTrue(coordinator.isRetirementInProgress)
            assertTrue(audioThread.get().startsWith(WORKER_NAME_PREFIX))
            assertTrue(videoThread.get().startsWith(WORKER_NAME_PREFIX))
            assertFalse(audioThread.get() == videoThread.get())

            releaseAudio.countDown()
            awaitCondition { audioComplete.get() }
            assertFalse(completed.await(50, TimeUnit.MILLISECONDS))
            assertTrue(coordinator.isRetirementInProgress)

            releaseVideo.countDown()
            assertTrue(completed.await(2, TimeUnit.SECONDS))
            assertFalse(coordinator.isRetirementInProgress)
        } finally {
            releaseAudio.countDown()
            releaseVideo.countDown()
            coordinator.close()
        }
    }

    @Test
    fun coordinatorWaitsForActualWorkerExitAfterBoundedCloseReturns() {
        val coordinator = DirectDisplayMediaRetirementCoordinator()
        val closeReturned = CountDownLatch(1)
        val workerComplete = AtomicBoolean()
        val completed = CountDownLatch(1)
        try {
            coordinator.retire(
                listOf(
                    DirectDisplayMediaRetirementTarget(
                        "MediaCodec",
                        requestClose = { closeReturned.countDown() },
                        shutdownComplete = workerComplete::get,
                    ),
                ),
                completed::countDown,
            )
            assertTrue(closeReturned.await(2, TimeUnit.SECONDS))
            assertFalse(completed.await(50, TimeUnit.MILLISECONDS))
            assertTrue(coordinator.isRetirementInProgress)

            workerComplete.set(true)
            assertTrue(completed.await(2, TimeUnit.SECONDS))
            assertFalse(coordinator.isRetirementInProgress)
        } finally {
            workerComplete.set(true)
            coordinator.close()
        }
    }

    @Test
    fun closeSuppressesPendingCallbackWhileEventualCleanupFinishes() {
        val coordinator = DirectDisplayMediaRetirementCoordinator()
        val closeRequested = CountDownLatch(1)
        val workerComplete = AtomicBoolean()
        val callbackCount = AtomicInteger()
        coordinator.retire(
            listOf(
                DirectDisplayMediaRetirementTarget(
                    "AudioTrack",
                    requestClose = { closeRequested.countDown() },
                    shutdownComplete = workerComplete::get,
                ),
            ),
        ) {
            callbackCount.incrementAndGet()
        }
        assertTrue(closeRequested.await(2, TimeUnit.SECONDS))

        coordinator.close()
        coordinator.close()
        assertThrows(IllegalStateException::class.java) {
            coordinator.retire(
                listOf(completedTarget("MediaCodec")),
                onComplete = {},
            )
        }
        workerComplete.set(true)
        awaitCondition { !coordinator.isRetirementInProgress }
        assertEquals(0, callbackCount.get())
    }

    @Test
    fun ownershipAndFailureInvariantsAreContained() {
        assertThrows(IllegalArgumentException::class.java) {
            DirectDisplayMediaRetirementTarget(
                " ",
                requestClose = {},
                shutdownComplete = { true },
            )
        }
        val coordinator = DirectDisplayMediaRetirementCoordinator()
        val allowShutdown = AtomicBoolean()
        val probeCount = AtomicInteger()
        val closeAttempted = CountDownLatch(1)
        try {
            coordinator.retire(
                listOf(
                    DirectDisplayMediaRetirementTarget(
                        "AudioTrack",
                        requestClose = {
                            closeAttempted.countDown()
                            throw IllegalStateException("close failed after shutdown request")
                        },
                        shutdownComplete = {
                            if (probeCount.getAndIncrement() == 0) {
                                throw IllegalStateException("transient probe failure")
                            }
                            allowShutdown.get()
                        },
                    ),
                ),
            ) {
                throw IllegalStateException("callback consumer failed")
            }
            assertTrue(closeAttempted.await(2, TimeUnit.SECONDS))
            assertThrows(IllegalStateException::class.java) {
                coordinator.retire(
                    listOf(completedTarget("MediaCodec")),
                    onComplete = {},
                )
            }
            assertThrows(IllegalArgumentException::class.java) {
                coordinator.retire(emptyList(), onComplete = {})
            }

            allowShutdown.set(true)
            awaitCondition { !coordinator.isRetirementInProgress }
            assertTrue(probeCount.get() >= 2)
        } finally {
            allowShutdown.set(true)
            coordinator.close()
        }
    }

    /** Build one controllably blocking media-retirement target. */
    private fun retirementTarget(
        description: String,
        started: CountDownLatch,
        release: CountDownLatch,
        complete: AtomicBoolean,
        threadName: AtomicReference<String>,
    ): DirectDisplayMediaRetirementTarget =
        DirectDisplayMediaRetirementTarget(
            description,
            requestClose = {
                threadName.set(Thread.currentThread().name)
                started.countDown()
                release.await()
                complete.set(true)
            },
            shutdownComplete = complete::get,
        )

    /** Build one target that is already safe to release after its close request. */
    private fun completedTarget(description: String): DirectDisplayMediaRetirementTarget =
        DirectDisplayMediaRetirementTarget(
            description,
            requestClose = {},
            shutdownComplete = { true },
        )

    /** Wait briefly for one asynchronous lifecycle transition. */
    private fun awaitCondition(condition: () -> Boolean) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2)
        while (!condition() && System.nanoTime() < deadline) {
            Thread.yield()
        }
        assertTrue(condition())
    }

    private companion object {
        const val WORKER_NAME_PREFIX = "Artemis-DirectDisplay-MediaRetirement-"
    }
}
