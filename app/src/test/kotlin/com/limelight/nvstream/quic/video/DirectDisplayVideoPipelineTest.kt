package com.limelight.nvstream.quic.video

import com.limelight.nvstream.quic.AcceptedVideoConfiguration
import com.limelight.nvstream.quic.QuicVideoChroma
import com.limelight.nvstream.quic.QuicVideoCodec
import com.limelight.nvstream.quic.QuicVideoDynamicRange
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.ArrayDeque
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * JVM coverage for the Android-independent direct-display Video pipeline.
 */
class DirectDisplayVideoPipelineTest {
    @Test
    fun presentationTimestampsSurviveMissingCallbacksWithConstantState() {
        var earlyPresentationTimeUs = 0L
        for (frameId in 1L..100_000L) {
            val presentationTimeUs =
                DirectDisplayPresentationTime.fromFrameId(frameId)
            if (frameId == 3L) {
                earlyPresentationTimeUs = presentationTimeUs
            }
            assertEquals(frameId, presentationTimeUs)
        }
        assertEquals(
            3L,
            DirectDisplayPresentationTime.frameIdFrom(earlyPresentationTimeUs),
        )
        assertEquals(
            100_000L,
            DirectDisplayPresentationTime.frameIdFrom(100_000L),
        )
        assertNull(DirectDisplayPresentationTime.frameIdFrom(0L))
        assertNull(DirectDisplayPresentationTime.frameIdFrom(1L shl 31))
        assertThrows(IllegalArgumentException::class.java) {
            DirectDisplayPresentationTime.fromFrameId(1L shl 31)
        }
    }

    @Test
    fun platformPolicyRequiresTruthfulFrameRenderedCallbacks() {
        assertFalse(DirectDisplayVideoPlatform.isSupported(21))
        assertFalse(DirectDisplayVideoPlatform.isSupported(22))
        assertTrue(DirectDisplayVideoPlatform.isSupported(23))
        assertTrue(DirectDisplayVideoPlatform.isSupported(36))
    }

    @Test
    fun limitsRejectUnboundedOrInternallyInconsistentValues() {
        val defaults = DirectDisplayVideoDecoderLimits()
        assertEquals(3, defaults.maximumOwnedFrames)
        assertEquals(16 * 1024 * 1024, defaults.maximumOwnedBytes)
        assertEquals(8 * 1024 * 1024, defaults.maximumAccessUnitBytes)
        assertEquals(
            32 * 1024 * 1024,
            DirectDisplayVideoDecoderLimits(
                maximumOwnedBytes = 32 * 1024 * 1024,
                maximumAccessUnitBytes = 32 * 1024 * 1024,
            ).maximumAccessUnitBytes,
        )
        assertThrows(IllegalArgumentException::class.java) {
            DirectDisplayVideoDecoderLimits(maximumOwnedFrames = 0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            DirectDisplayVideoDecoderLimits(maximumOwnedFrames = 33)
        }
        assertThrows(IllegalArgumentException::class.java) {
            DirectDisplayVideoDecoderLimits(maximumOwnedBytes = 65_535)
        }
        assertThrows(IllegalArgumentException::class.java) {
            DirectDisplayVideoDecoderLimits(maximumOwnedBytes = 32 * 1024 * 1024 + 1)
        }
        assertThrows(IllegalArgumentException::class.java) {
            DirectDisplayVideoDecoderLimits(maximumAccessUnitBytes = 65_535)
        }
        assertThrows(IllegalArgumentException::class.java) {
            DirectDisplayVideoDecoderLimits(
                maximumOwnedBytes = 128 * 1024,
                maximumAccessUnitBytes = 128 * 1024 + 1,
            )
        }
    }

    @Test
    fun boundedThreadShutdownWaitsForExitAndPreservesInterruptStatus() {
        val started = CountDownLatch(1)
        val stop = CountDownLatch(1)
        val target =
            Thread {
                started.countDown()
                try {
                    stop.await()
                } catch (_: InterruptedException) {
                    // The shutdown request intentionally wakes the target.
                }
            }
        target.start()
        assertTrue(started.await(2, TimeUnit.SECONDS))
        val completed = CountDownLatch(1)
        val callerInterruptRestored = AtomicInteger()
        val caller =
            Thread {
                Thread.currentThread().interrupt()
                assertTrue(
                    DirectDisplayBoundedThreadShutdown.requestAndJoin(
                        target,
                        1_000L,
                    ) {
                        stop.countDown()
                        target.interrupt()
                    },
                )
                if (Thread.currentThread().isInterrupted) {
                    callerInterruptRestored.incrementAndGet()
                }
                completed.countDown()
            }
        caller.start()
        assertTrue(completed.await(2, TimeUnit.SECONDS))
        caller.join(2_000L)
        assertFalse(target.isAlive)
        assertFalse(caller.isAlive)
        assertEquals(1, callerInterruptRestored.get())
    }

    @Test
    fun boundedThreadShutdownAvoidsSelfJoin() {
        val completed = CountDownLatch(1)
        val shutdownRequests = AtomicInteger()
        lateinit var target: Thread
        target =
            Thread {
                assertFalse(
                    DirectDisplayBoundedThreadShutdown.requestAndJoin(
                        target,
                        1_000L,
                    ) {
                        shutdownRequests.incrementAndGet()
                    },
                )
                completed.countDown()
            }
        target.start()
        assertTrue(completed.await(2, TimeUnit.SECONDS))
        target.join(2_000L)
        assertFalse(target.isAlive)
        assertEquals(1, shutdownRequests.get())
    }

    @Test
    fun exactDuplicateConfigurationIsIdempotentButConflictIsTerminal() {
        val callbacks = RecordingListener()
        val factory = FakeBackendFactory()
        val pipeline = pipeline(factory, callbacks)
        try {
            val configuration = acceptedVideo()
            assertEquals(
                DirectDisplayVideoConfigureResult.ACCEPTED,
                pipeline.configure(configuration),
            )
            assertEquals(
                DirectDisplayVideoConfigureResult.UNCHANGED,
                pipeline.configure(acceptedVideo()),
            )
            assertTrue(factory.created.await(2, TimeUnit.SECONDS))
            assertEquals(1, factory.createCount.get())

            assertEquals(
                DirectDisplayVideoConfigureResult.CONFLICT,
                pipeline.configure(acceptedVideo(bitrateKbps = 19_999)),
            )
            callbacks.awaitFailure()
            assertEquals(
                DirectDisplayVideoDecoderFailureReason.CONFIGURATION_CONFLICT,
                callbacks.failures.single().reason,
            )
            assertEquals(
                DirectDisplayVideoConfigureResult.CLOSED,
                pipeline.configure(configuration),
            )
            assertEquals(1, factory.createCount.get())
        } finally {
            pipeline.close()
        }
    }

    @Test
    fun configurationReadyWaitsForBackendAndReturnsTheOriginalInstance() {
        val createGate = CountDownLatch(1)
        val callbacks = RecordingListener()
        val factory = FakeBackendFactory(createGate = createGate)
        val pipeline = pipeline(factory, callbacks)
        val configuration = acceptedVideo()
        try {
            assertEquals(
                DirectDisplayVideoConfigureResult.ACCEPTED,
                pipeline.configure(configuration),
            )
            assertFalse(callbacks.configurationReady.await(50, TimeUnit.MILLISECONDS))
            assertTrue(callbacks.configurations.isEmpty())

            createGate.countDown()
            callbacks.awaitConfiguration()
            assertSame(configuration, callbacks.configurations.single())
            assertEquals(
                DirectDisplayVideoConfigureResult.UNCHANGED,
                pipeline.configure(acceptedVideo()),
            )
            assertEquals(1, callbacks.configurations.size)
        } finally {
            createGate.countDown()
            pipeline.close()
        }
    }

    @Test
    fun preparedReplacementColdSwitchesOneBackendAndScopesCallbacks() {
        val callbacks = RecordingListener()
        val factory = FakeBackendFactory()
        val pipeline = pipeline(factory, callbacks)
        val predecessor = acceptedVideo(codecConfigurationGeneration = 7)
        val successor =
            acceptedVideo(
                width = 2560,
                height = 1440,
                bitrateKbps = 28_000,
                codecConfigurationGeneration = 8,
            )
        try {
            assertEquals(
                DirectDisplayVideoConfigureResult.ACCEPTED,
                pipeline.configure(predecessor),
            )
            awaitCondition { callbacks.configurations.size == 1 }
            assertSame(predecessor, callbacks.configurations.single())

            assertEquals(
                DirectDisplayVideoReplacementPrepareResult.PREPARED,
                pipeline.prepareReplacement(successor),
            )
            assertEquals(
                DirectDisplayVideoReplacementPrepareResult.UNCHANGED,
                pipeline.prepareReplacement(successor),
            )
            assertEquals(1, factory.createCount.get())
            assertEquals(
                DirectDisplayVideoSubmitResult.ACCEPTED,
                pipeline.submitAccessUnit(accessUnit(), 1, true, 7),
            )
            factory.backend.awaitSubmissions(1)

            val predecessorRelease = factory.surfaceReleaseCallbacks.single()
            assertEquals(
                DirectDisplayVideoReplacementCommitResult.COMMITTED,
                pipeline.commitReplacement(),
            )
            awaitCondition {
                factory.createCount.get() == 2 && callbacks.configurations.size == 2
            }
            assertEquals(1, factory.backend.closeCount.get())
            assertSame(successor, callbacks.configurations.last())

            predecessorRelease(2)
            assertTrue(callbacks.releasedToSurfaceFrames.isEmpty())
            assertEquals(
                DirectDisplayVideoSubmitResult.ACCEPTED,
                pipeline.submitAccessUnit(accessUnit(), 1, true, 8),
            )
            factory.replacementBackend.awaitSubmissions(1)
            factory.releaseToSurface(1)
            assertEquals(listOf(1L), callbacks.releasedToSurfaceFrames)
            assertEquals(
                DirectDisplayVideoReplacementCommitResult.NOT_PREPARED,
                pipeline.commitReplacement(),
            )
        } finally {
            pipeline.close()
        }
        assertEquals(1, factory.replacementBackend.closeCount.get())
    }

    @Test
    fun rejectedOrCancelledReplacementLeavesPredecessorUntouched() {
        val factory = FakeBackendFactory()
        val pipeline = pipeline(factory)
        try {
            pipeline.configure(acceptedVideo())
            assertTrue(factory.created.await(2, TimeUnit.SECONDS))
            assertEquals(
                DirectDisplayVideoReplacementPrepareResult.UNSUPPORTED,
                pipeline.prepareReplacement(acceptedVideo(codec = QuicVideoCodec.HEVC)),
            )
            assertEquals(
                DirectDisplayVideoReplacementPrepareResult.PREPARED,
                pipeline.prepareReplacement(acceptedVideo(codecConfigurationGeneration = 8)),
            )
            assertEquals(
                DirectDisplayVideoReplacementPrepareResult.CONFLICT,
                pipeline.prepareReplacement(acceptedVideo(codecConfigurationGeneration = 9)),
            )
            assertTrue(pipeline.cancelReplacement())
            assertFalse(pipeline.cancelReplacement())
            assertEquals(1, factory.createCount.get())
            assertEquals(0, factory.backend.closeCount.get())
            assertEquals(
                DirectDisplayVideoSubmitResult.ACCEPTED,
                pipeline.submitAccessUnit(accessUnit(), 1, true, 7),
            )
            factory.backend.awaitSubmissions(1)
        } finally {
            pipeline.close()
        }
    }

    @Test
    fun configurationReadyQueuedAcrossCloseIsSuppressed() {
        val callbackExecutor = ManualExecutor()
        val callbacks = RecordingListener()
        val factory = FakeBackendFactory()
        val pipeline =
            DirectDisplayVideoPipeline(
                DirectDisplayVideoDecoderLimits(),
                callbackExecutor,
                callbacks,
                factory,
            )
        pipeline.configure(acceptedVideo())
        assertTrue(factory.created.await(2, TimeUnit.SECONDS))
        awaitCondition {
            callbackExecutor.hasPending()
        }
        pipeline.close()
        assertTrue(callbackExecutor.runNext())
        assertTrue(callbacks.configurations.isEmpty())
        assertFalse(callbackExecutor.runNext())
    }

    @Test
    fun unsupportedCodecProfilesAndPixelFormatsFailClosed() {
        val unsupported =
            listOf(
                acceptedVideo(codec = QuicVideoCodec.HEVC),
                acceptedVideo(profile = 0),
                acceptedVideo(profile = 110),
                acceptedVideo(bitDepth = 10),
                acceptedVideo(codec = QuicVideoCodec.HEVC, profile = 2, bitDepth = 10),
                acceptedVideo(codec = QuicVideoCodec.HEVC, profile = 1, bitDepth = 10, dynamicRange = QuicVideoDynamicRange.HDR10),
                acceptedVideo(codec = QuicVideoCodec.HEVC, profile = 2, bitDepth = 8, dynamicRange = QuicVideoDynamicRange.HDR10),
                acceptedVideo(chroma = QuicVideoChroma.YUV444),
                acceptedVideo(dynamicRange = QuicVideoDynamicRange.HDR10),
            )
        for (configuration in unsupported) {
            val callbacks = RecordingListener()
            val factory = FakeBackendFactory()
            val pipeline = pipeline(factory, callbacks)
            try {
                assertEquals(
                    DirectDisplayVideoConfigureResult.UNSUPPORTED,
                    pipeline.configure(configuration),
                )
                callbacks.awaitFailure()
                assertEquals(
                    DirectDisplayVideoDecoderFailureReason.UNSUPPORTED_CONFIGURATION,
                    callbacks.failures.single().reason,
                )
                assertEquals(0, factory.createCount.get())
            } finally {
                pipeline.close()
            }
        }
    }

    @Test
    fun hdr10RequiresMain10AndReachesDecoderConfiguration() {
        val factory = FakeBackendFactory()
        val pipeline = pipeline(factory)
        try {
            val hdr = acceptedVideo(codec = QuicVideoCodec.HEVC, profile = 2, bitDepth = 10,
                dynamicRange = QuicVideoDynamicRange.HDR10)
            assertEquals(DirectDisplayVideoConfigureResult.ACCEPTED, pipeline.configure(hdr))
            assertTrue(factory.created.await(2, TimeUnit.SECONDS))
            assertTrue(factory.formats.single().hdr10)
        } finally {
            pipeline.close()
        }
    }

    @Test
    fun everySupportedCodecAndEightBitProfileCreatesItsOwnBackendFormat() {
        val formats = listOf(66, 77, 88, 100).map { QuicVideoCodec.H264 to it } + (QuicVideoCodec.HEVC to 1)
        for ((codec, profile) in formats) {
            val factory = FakeBackendFactory()
            val pipeline = pipeline(factory)
            try {
                assertEquals(
                    DirectDisplayVideoConfigureResult.ACCEPTED,
                    pipeline.configure(acceptedVideo(codec = codec, profile = profile)),
                )
                assertTrue(factory.created.await(2, TimeUnit.SECONDS))
                assertEquals(codec, factory.formats.single().codec)
                assertEquals(profile, factory.formats.single().profile)
                assertEquals(1920, factory.formats.single().width)
                assertEquals(1080, factory.formats.single().height)
                assertEquals(60L, factory.formats.single().frameRateNumerator)
                assertEquals(1L, factory.formats.single().frameRateDenominator)
                assertEquals(7L, factory.formats.single().codecConfigurationGeneration)
                assertEquals(
                    DirectDisplayVideoDecoderLimits.DEFAULT_MAXIMUM_ACCESS_UNIT_BYTES,
                    factory.formats.single().maximumAccessUnitBytes,
                )
            } finally {
                pipeline.close()
            }
        }
    }

    @Test
    fun rejectedInputOwnershipIsClearedSynchronously() {
        val pipeline = pipeline(FakeBackendFactory())
        try {
            val beforeConfiguration = accessUnit()
            assertEquals(
                DirectDisplayVideoSubmitResult.NOT_CONFIGURED,
                pipeline.submitAccessUnit(beforeConfiguration, 1, true, 7),
            )
            assertCleared(beforeConfiguration)

            assertEquals(
                DirectDisplayVideoConfigureResult.ACCEPTED,
                pipeline.configure(acceptedVideo()),
            )
            val empty = ByteArray(0)
            assertEquals(
                DirectDisplayVideoSubmitResult.INVALID_ACCESS_UNIT,
                pipeline.submitAccessUnit(empty, 1, true, 7),
            )
            val notAnnexB = byteArrayOf(1, 2, 3, 4, 5)
            assertEquals(
                DirectDisplayVideoSubmitResult.INVALID_ACCESS_UNIT,
                pipeline.submitAccessUnit(notAnnexB, 1, true, 7),
            )
            assertCleared(notAnnexB)

            val invalidFrameId = accessUnit()
            assertEquals(
                DirectDisplayVideoSubmitResult.STALE_FRAME,
                pipeline.submitAccessUnit(invalidFrameId, 0, true, 7),
            )
            assertCleared(invalidFrameId)
        } finally {
            pipeline.close()
        }
    }

    @Test
    fun initialPredictionFramesWaitForKeyFrameAndAcceptedBytesAreCleared() {
        val factory = FakeBackendFactory()
        val pipeline = pipeline(factory)
        try {
            pipeline.configure(acceptedVideo())
            val prediction = accessUnit(nalType = 1)
            assertEquals(
                DirectDisplayVideoSubmitResult.AWAITING_KEY_FRAME,
                pipeline.submitAccessUnit(prediction, 1, false, 7),
            )
            assertCleared(prediction)

            val keyFrame = accessUnit(nalType = 5)
            assertEquals(
                DirectDisplayVideoSubmitResult.ACCEPTED,
                pipeline.submitAccessUnit(keyFrame, 2, true, 7),
            )
            factory.backend.awaitSubmissions(1)
            awaitCondition {
                keyFrame.all { it == 0.toByte() }
            }
            assertEquals(listOf(2L), factory.backend.submittedFrameIds)
            assertTrue(factory.backend.submittedKeyFrames.single())
            assertEquals(
                5,
                factory.backend.submittedBytes
                    .single()[4]
                    .toInt() and 0x1f,
            )
        } finally {
            pipeline.close()
        }
    }

    @Test
    fun generationMismatchClearsBacklogAndRequiresANewKeyFrame() {
        val createGate = CountDownLatch(1)
        val factory = FakeBackendFactory(createGate = createGate)
        val pipeline = pipeline(factory)
        try {
            pipeline.configure(acceptedVideo())
            val keyFrame = accessUnit()
            val queuedPrediction = accessUnit(nalType = 1)
            assertEquals(
                DirectDisplayVideoSubmitResult.ACCEPTED,
                pipeline.submitAccessUnit(keyFrame, 1, true, 7),
            )
            assertEquals(
                DirectDisplayVideoSubmitResult.ACCEPTED,
                pipeline.submitAccessUnit(queuedPrediction, 2, false, 7),
            )

            val wrongGeneration = accessUnit(nalType = 1)
            assertEquals(
                DirectDisplayVideoSubmitResult.GENERATION_MISMATCH,
                pipeline.submitAccessUnit(wrongGeneration, 3, false, 8),
            )
            assertCleared(keyFrame)
            assertCleared(queuedPrediction)
            assertCleared(wrongGeneration)

            val predictionAfterMismatch = accessUnit(nalType = 1)
            assertEquals(
                DirectDisplayVideoSubmitResult.AWAITING_KEY_FRAME,
                pipeline.submitAccessUnit(predictionAfterMismatch, 3, false, 7),
            )
            assertCleared(predictionAfterMismatch)
            val recovery = accessUnit()
            assertEquals(
                DirectDisplayVideoSubmitResult.ACCEPTED,
                pipeline.submitAccessUnit(recovery, 4, true, 7),
            )
            createGate.countDown()
            factory.backend.awaitSubmissions(1)
            assertEquals(listOf(4L), factory.backend.submittedFrameIds)
            assertEquals(1, factory.backend.flushCount.get())
        } finally {
            createGate.countDown()
            pipeline.close()
        }
    }

    @Test
    fun frameGapDiscardsPredictionUntilRecoveryAndStaleFrameIsRejected() {
        val callbacks = RecordingListener()
        val factory = FakeBackendFactory()
        val pipeline = pipeline(factory, callbacks)
        try {
            pipeline.configure(acceptedVideo())
            assertEquals(
                DirectDisplayVideoSubmitResult.ACCEPTED,
                pipeline.submitAccessUnit(accessUnit(), 1, true, 7),
            )
            factory.backend.awaitSubmissions(1)

            val gapPrediction = accessUnit(nalType = 1)
            assertEquals(
                DirectDisplayVideoSubmitResult.AWAITING_KEY_FRAME,
                pipeline.submitAccessUnit(gapPrediction, 3, false, 7),
            )
            assertCleared(gapPrediction)
            val stale = accessUnit()
            assertEquals(
                DirectDisplayVideoSubmitResult.STALE_FRAME,
                pipeline.submitAccessUnit(stale, 2, true, 7),
            )
            assertCleared(stale)

            assertEquals(
                DirectDisplayVideoSubmitResult.ACCEPTED,
                pipeline.submitAccessUnit(accessUnit(), 4, true, 7),
            )
            factory.backend.awaitSubmissions(2)
            assertEquals(listOf(1L, 4L), factory.backend.submittedFrameIds)
            awaitCondition {
                callbacks.submittedKeyFrames == listOf(1L, 4L)
            }
            assertEquals(1, factory.backend.flushCount.get())
        } finally {
            pipeline.close()
        }
    }

    @Test
    fun continuingPredictionFramesRetryLostKeyWithBackoffUntilRecovery() {
        var nowMillis = 0L
        val factory = FakeBackendFactory()
        val pipeline = pipeline(factory, nanoTime = { nowMillis * 1_000_000L })
        fun predict(frameId: Long, atMillis: Long): DirectDisplayVideoSubmitResult {
            nowMillis = atMillis
            return pipeline.submitAccessUnit(accessUnit(nalType = 1), frameId, false, 7)
        }
        try {
            pipeline.configure(acceptedVideo())
            assertEquals(DirectDisplayVideoSubmitResult.ACCEPTED, pipeline.submitAccessUnit(accessUnit(), 1, true, 7))
            factory.backend.awaitSubmissions(1)
            // Both the missing prediction frame and the first requested IDR lost every shard.
            assertEquals(DirectDisplayVideoSubmitResult.AWAITING_KEY_FRAME, predict(3, 0))
            assertEquals(DirectDisplayVideoSubmitResult.AWAITING_KEY_FRAME, predict(5, 499))
            assertEquals(DirectDisplayVideoSubmitResult.STALE_FRAME, predict(5, 500))
            assertEquals(DirectDisplayVideoSubmitResult.RETRY_KEY_FRAME, predict(6, 500))
            assertEquals(DirectDisplayVideoSubmitResult.AWAITING_KEY_FRAME, predict(7, 1_499))
            assertEquals(DirectDisplayVideoSubmitResult.RETRY_KEY_FRAME, predict(8, 1_500))
            assertEquals(DirectDisplayVideoSubmitResult.AWAITING_KEY_FRAME, predict(9, 3_499))
            assertEquals(DirectDisplayVideoSubmitResult.RETRY_KEY_FRAME, predict(10, 3_500))
            assertEquals(DirectDisplayVideoSubmitResult.RETRY_KEY_FRAME, predict(11, 5_500))
            assertEquals(DirectDisplayVideoSubmitResult.ACCEPTED, pipeline.submitAccessUnit(accessUnit(), 12, true, 7))
            assertEquals(DirectDisplayVideoSubmitResult.ACCEPTED, predict(13, 12_000))
            factory.backend.awaitSubmissions(3)
            assertEquals(listOf(1L, 12L, 13L), factory.backend.submittedFrameIds)

            assertEquals(DirectDisplayVideoSubmitResult.AWAITING_KEY_FRAME, predict(15, 12_001))
            assertEquals(DirectDisplayVideoSubmitResult.RETRY_KEY_FRAME, predict(16, 12_501))
        } finally {
            pipeline.close()
        }
    }

    @Test
    fun frameIdDoesNotWrapWithinASession() {
        val factory = FakeBackendFactory()
        val pipeline = pipeline(factory)
        try {
            pipeline.configure(acceptedVideo())
            assertEquals(
                DirectDisplayVideoSubmitResult.ACCEPTED,
                pipeline.submitAccessUnit(accessUnit(), 1L, true, 7),
            )
            factory.backend.awaitSubmissions(1)
            assertEquals(
                DirectDisplayVideoSubmitResult.ACCEPTED,
                pipeline.submitAccessUnit(accessUnit(), Int.MAX_VALUE.toLong(), true, 7),
            )
            val duplicateMaximum = accessUnit()
            assertEquals(
                DirectDisplayVideoSubmitResult.STALE_FRAME,
                pipeline.submitAccessUnit(
                    duplicateMaximum,
                    Int.MAX_VALUE.toLong(),
                    true,
                    7,
                ),
            )
            assertCleared(duplicateMaximum)
            val restarted = accessUnit(nalType = 1)
            assertEquals(
                DirectDisplayVideoSubmitResult.STALE_FRAME,
                pipeline.submitAccessUnit(
                    restarted,
                    1L,
                    false,
                    7,
                ),
            )
            assertCleared(restarted)
            factory.backend.awaitSubmissions(2)
            assertEquals(
                listOf(1L, Int.MAX_VALUE.toLong()),
                factory.backend.submittedFrameIds,
            )
            assertEquals(1, factory.backend.flushCount.get())
        } finally {
            pipeline.close()
        }
    }

    @Test
    fun countOverflowClearsBacklogAndNewKeyFrameReplacesIt() {
        val createGate = CountDownLatch(1)
        val factory = FakeBackendFactory(createGate = createGate)
        val pipeline =
            pipeline(
                factory,
                limits =
                    DirectDisplayVideoDecoderLimits(
                        maximumOwnedFrames = 2,
                        maximumOwnedBytes = 128 * 1024,
                        maximumAccessUnitBytes = 64 * 1024,
                    ),
            )
        try {
            pipeline.configure(acceptedVideo())
            val first = accessUnit()
            val second = accessUnit(nalType = 1)
            assertEquals(
                DirectDisplayVideoSubmitResult.ACCEPTED,
                pipeline.submitAccessUnit(first, 1, true, 7),
            )
            assertEquals(
                DirectDisplayVideoSubmitResult.ACCEPTED,
                pipeline.submitAccessUnit(second, 2, false, 7),
            )

            val recovery = accessUnit()
            assertEquals(
                DirectDisplayVideoSubmitResult.ACCEPTED,
                pipeline.submitAccessUnit(recovery, 3, true, 7),
            )
            assertCleared(first)
            assertCleared(second)
            createGate.countDown()
            factory.backend.awaitSubmissions(1)
            assertEquals(listOf(3L), factory.backend.submittedFrameIds)
            assertEquals(1, factory.backend.flushCount.get())
        } finally {
            createGate.countDown()
            pipeline.close()
        }
    }

    @Test
    fun inFlightFrameParticipatesInCountAndByteBudgets() {
        val callbacks = RecordingListener()
        val factory = FakeBackendFactory()
        factory.backend.tryAgain.set(Int.MAX_VALUE)
        val pipeline =
            pipeline(
                factory,
                callbacks,
                limits =
                    DirectDisplayVideoDecoderLimits(
                        maximumOwnedFrames = 1,
                        maximumOwnedBytes = 64 * 1024,
                        maximumAccessUnitBytes = 64 * 1024,
                    ),
            )
        try {
            pipeline.configure(acceptedVideo())
            val inFlight = accessUnit(size = 40 * 1024)
            assertEquals(
                DirectDisplayVideoSubmitResult.ACCEPTED,
                pipeline.submitAccessUnit(inFlight, 1, true, 7),
            )
            assertTrue(factory.backend.firstSubmit.await(2, TimeUnit.SECONDS))

            val overflow = accessUnit()
            assertEquals(
                DirectDisplayVideoSubmitResult.OVERFLOW,
                pipeline.submitAccessUnit(overflow, 2, true, 7),
            )
            assertCleared(overflow)
            assertFalse(inFlight.all { it == 0.toByte() })
            assertTrue(callbacks.submittedKeyFrames.isEmpty())

            factory.backend.tryAgain.set(0)
            callbacks.awaitKeyFrameSubmission()
            awaitCondition {
                inFlight.all { it == 0.toByte() }
            }
            val recovery = accessUnit()
            assertEquals(
                DirectDisplayVideoSubmitResult.ACCEPTED,
                pipeline.submitAccessUnit(recovery, 3, true, 7),
            )
            awaitCondition {
                callbacks.submittedKeyFrames == listOf(1L, 3L)
            }
        } finally {
            factory.backend.tryAgain.set(0)
            pipeline.close()
            assertCleared(factory.backend.lastOfferedBytes!!)
        }
    }

    @Test
    fun oversizedAccessUnitClearsBacklogAndRequiresRecoveryKeyFrame() {
        val createGate = CountDownLatch(1)
        val factory = FakeBackendFactory(createGate = createGate)
        val pipeline =
            pipeline(
                factory,
                limits =
                    DirectDisplayVideoDecoderLimits(
                        maximumOwnedFrames = 4,
                        maximumOwnedBytes = 256 * 1024,
                        maximumAccessUnitBytes = 64 * 1024,
                    ),
            )
        try {
            pipeline.configure(acceptedVideo())
            val queued = accessUnit()
            pipeline.submitAccessUnit(queued, 1, true, 7)
            val oversized = accessUnit(size = 64 * 1024 + 1)
            assertEquals(
                DirectDisplayVideoSubmitResult.ACCESS_UNIT_TOO_LARGE,
                pipeline.submitAccessUnit(oversized, 2, true, 7),
            )
            assertCleared(queued)
            assertCleared(oversized)
            val prediction = accessUnit(nalType = 1)
            assertEquals(
                DirectDisplayVideoSubmitResult.AWAITING_KEY_FRAME,
                pipeline.submitAccessUnit(prediction, 2, false, 7),
            )
        } finally {
            createGate.countDown()
            pipeline.close()
        }
    }

    @Test
    fun retryPreservesFrameOrderAndCloseClearsQueuedAndInFlightBytes() {
        val factory = FakeBackendFactory()
        factory.backend.tryAgain.set(3)
        val pipeline = pipeline(factory)
        val first = accessUnit()
        val second = accessUnit(nalType = 1)
        pipeline.configure(acceptedVideo())
        assertEquals(
            DirectDisplayVideoSubmitResult.ACCEPTED,
            pipeline.submitAccessUnit(first, 1, true, 7),
        )
        assertEquals(
            DirectDisplayVideoSubmitResult.ACCEPTED,
            pipeline.submitAccessUnit(second, 2, false, 7),
        )
        factory.backend.awaitSubmissions(2)
        assertEquals(listOf(1L, 2L), factory.backend.submittedFrameIds)
        assertTrue(factory.backend.submitAttempts.get() >= 5)
        pipeline.close()
        pipeline.close()
        assertCleared(first)
        assertCleared(second)

        val afterClose = accessUnit()
        assertEquals(
            DirectDisplayVideoSubmitResult.CLOSED,
            pipeline.submitAccessUnit(afterClose, 3, true, 7),
        )
        assertCleared(afterClose)
        assertEquals(1, factory.backend.closeCount.get())
    }

    @Test
    fun keyFrameSubmissionEventRequiresBackendConsumption() {
        val callbacks = RecordingListener()
        val factory = FakeBackendFactory()
        val submitGate = CountDownLatch(1)
        factory.backend.submitGate = submitGate
        val pipeline = pipeline(factory, callbacks)
        try {
            pipeline.configure(acceptedVideo())
            callbacks.awaitConfiguration()
            assertEquals(
                DirectDisplayVideoSubmitResult.ACCEPTED,
                pipeline.submitAccessUnit(accessUnit(), 1, true, 7),
            )
            assertTrue(factory.backend.firstSubmit.await(2, TimeUnit.SECONDS))
            assertTrue(callbacks.submittedKeyFrames.isEmpty())

            submitGate.countDown()
            callbacks.awaitKeyFrameSubmission()
            assertEquals(listOf(1L), callbacks.submittedKeyFrames)

            assertEquals(
                DirectDisplayVideoSubmitResult.ACCEPTED,
                pipeline.submitAccessUnit(accessUnit(nalType = 1), 2, false, 7),
            )
            factory.backend.awaitSubmissions(2)
            assertEquals(listOf(1L), callbacks.submittedKeyFrames)
        } finally {
            pipeline.close()
        }
    }

    @Test
    fun boundedCloseDefersOnlyInFlightCleanupAndNeverEmitsLaterCallbacks() {
        val callbacks = RecordingListener()
        val factory = FakeBackendFactory()
        val submitGate = CountDownLatch(1)
        factory.backend.submitGate = submitGate
        val pipeline =
            DirectDisplayVideoPipeline(
                DirectDisplayVideoDecoderLimits(),
                Executor(Runnable::run),
                callbacks,
                factory,
                closeWaitMillis = 25L,
            )
        val frame = accessUnit()
        pipeline.configure(acceptedVideo())
        callbacks.awaitConfiguration()
        assertEquals(
            DirectDisplayVideoSubmitResult.ACCEPTED,
            pipeline.submitAccessUnit(frame, 1, true, 7),
        )
        assertTrue(factory.backend.firstSubmit.await(2, TimeUnit.SECONDS))

        val closeStarted = System.nanoTime()
        pipeline.close()
        val closeMillis =
            TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - closeStarted)
        assertTrue("close exceeded its bounded wait: $closeMillis ms", closeMillis < 1_000L)
        assertFalse(pipeline.isShutdownComplete())
        assertFalse(frame.all { it == 0.toByte() })

        factory.render(1)
        assertTrue(callbacks.firstFrames.isEmpty())
        submitGate.countDown()
        awaitCondition {
            pipeline.isShutdownComplete() &&
                frame.all { it == 0.toByte() }
        }
        pipeline.close()
        assertEquals(1, factory.backend.closeCount.get())
        factory.render(2)
        assertTrue(callbacks.firstFrames.isEmpty())
        assertTrue(callbacks.submittedKeyFrames.isEmpty())
    }

    @Test
    fun firstRenderedFrameIsReportedOnceAndIgnoredAfterClose() {
        val callbackExecutor = ManualExecutor()
        val callbacks = RecordingListener()
        val factory = FakeBackendFactory()
        val pipeline =
            DirectDisplayVideoPipeline(
                DirectDisplayVideoDecoderLimits(),
                callbackExecutor,
                callbacks,
                factory,
            )
        pipeline.configure(acceptedVideo())
        assertTrue(factory.created.await(2, TimeUnit.SECONDS))
        awaitCondition {
            callbackExecutor.hasPending()
        }
        factory.render(9)
        factory.render(10)
        assertTrue(callbackExecutor.runNext())
        assertEquals(1, callbacks.configurations.size)
        assertTrue(callbackExecutor.runNext())
        assertEquals(listOf(9L), callbacks.firstFrames)
        assertFalse(callbackExecutor.runNext())

        pipeline.close()
        factory.render(11)
        assertFalse(callbackExecutor.runNext())
        assertEquals(listOf(9L), callbacks.firstFrames)
    }

    @Test
    fun firstSurfaceReleaseIsReportedOnceAndIgnoredAfterClose() {
        val callbackExecutor = ManualExecutor()
        val callbacks = RecordingListener()
        val factory = FakeBackendFactory()
        val pipeline =
            DirectDisplayVideoPipeline(
                DirectDisplayVideoDecoderLimits(),
                callbackExecutor,
                callbacks,
                factory,
            )
        pipeline.configure(acceptedVideo())
        assertTrue(factory.created.await(2, TimeUnit.SECONDS))
        awaitCondition {
            callbackExecutor.hasPending()
        }
        factory.releaseToSurface(7)
        factory.releaseToSurface(8)
        assertTrue(callbackExecutor.runNext())
        assertEquals(1, callbacks.configurations.size)
        assertTrue(callbackExecutor.runNext())
        assertEquals(listOf(7L), callbacks.releasedToSurfaceFrames)
        assertFalse(callbackExecutor.runNext())

        pipeline.close()
        factory.releaseToSurface(9)
        assertFalse(callbackExecutor.runNext())
        assertEquals(listOf(7L), callbacks.releasedToSurfaceFrames)
    }

    @Test
    fun surfaceReleaseQueuedAcrossCloseIsSuppressed() {
        val callbackExecutor = ManualExecutor()
        val callbacks = RecordingListener()
        val factory = FakeBackendFactory()
        val pipeline =
            DirectDisplayVideoPipeline(
                DirectDisplayVideoDecoderLimits(),
                callbackExecutor,
                callbacks,
                factory,
            )
        pipeline.configure(acceptedVideo())
        assertTrue(factory.created.await(2, TimeUnit.SECONDS))
        awaitCondition {
            callbackExecutor.hasPending()
        }
        assertTrue(callbackExecutor.runNext())
        assertEquals(1, callbacks.configurations.size)

        factory.releaseToSurface(7)
        pipeline.close()
        assertTrue(callbackExecutor.runNext())
        assertTrue(callbacks.releasedToSurfaceFrames.isEmpty())
        assertFalse(callbackExecutor.runNext())
    }

    @Test
    fun classifiedBackendFailureIsTerminalAndClearsOwnedFrames() {
        val callbacks = RecordingListener()
        val factory = FakeBackendFactory()
        factory.backend.submitFailure =
            DirectDisplayVideoBackendException(
                DirectDisplayVideoDecoderFailureReason.INPUT_BUFFER_TOO_SMALL,
            )
        val pipeline = pipeline(factory, callbacks)
        try {
            pipeline.configure(acceptedVideo())
            val frame = accessUnit()
            pipeline.submitAccessUnit(frame, 1, true, 7)
            callbacks.awaitFailure()
            assertEquals(
                DirectDisplayVideoDecoderFailureReason.INPUT_BUFFER_TOO_SMALL,
                callbacks.failures.single().reason,
            )
            awaitCondition {
                frame.all { it == 0.toByte() }
            }
            assertEquals(
                DirectDisplayVideoSubmitResult.DECODER_FAILED,
                pipeline.submitAccessUnit(accessUnit(), 2, true, 7),
            )
        } finally {
            pipeline.close()
        }
    }

    /**
     * Verifies a linearized backend failure remains distinguishable before its asynchronous
     * terminal callback runs.
     */
    @Test
    fun terminalFailureDispositionPrecedesQueuedFailureCallback() {
        val callbackExecutor = ManualExecutor()
        val callbacks = RecordingListener()
        val factory = FakeBackendFactory()
        val pipeline =
            DirectDisplayVideoPipeline(
                DirectDisplayVideoDecoderLimits(),
                callbackExecutor,
                callbacks,
                factory,
            )
        try {
            pipeline.configure(acceptedVideo())
            assertTrue(factory.created.await(2, TimeUnit.SECONDS))
            awaitCondition {
                callbackExecutor.hasPending()
            }
            assertTrue(callbackExecutor.runNext())
            assertEquals(1, callbacks.configurations.size)

            factory.backend.submitFailure =
                DirectDisplayVideoBackendException(
                    DirectDisplayVideoDecoderFailureReason.OUTPUT_FORMAT_MISMATCH,
                )
            val failedFrame = accessUnit()
            assertEquals(
                DirectDisplayVideoSubmitResult.ACCEPTED,
                pipeline.submitAccessUnit(failedFrame, 1, true, 7),
            )
            assertTrue(factory.backend.firstSubmit.await(2, TimeUnit.SECONDS))
            awaitCondition {
                callbackExecutor.hasPending()
            }
            assertTrue(callbacks.failures.isEmpty())

            val subsequentFrame = accessUnit(nalType = 1)
            assertEquals(
                DirectDisplayVideoSubmitResult.DECODER_FAILED,
                pipeline.submitAccessUnit(subsequentFrame, 2, false, 7),
            )
            assertCleared(subsequentFrame)
            assertTrue(callbacks.failures.isEmpty())

            assertTrue(callbackExecutor.runNext())
            assertEquals(
                DirectDisplayVideoDecoderFailureReason.OUTPUT_FORMAT_MISMATCH,
                callbacks.failures.single().reason,
            )
            assertFalse(callbackExecutor.runNext())
        } finally {
            pipeline.close()
        }
    }

    @Test
    fun backendCreationAndUnclassifiedWorkerFailuresAreReported() {
        val initializationCallbacks = RecordingListener()
        val initializationFactory =
            FakeBackendFactory(
                createFailure = IllegalStateException("no codec"),
            )
        val initializationPipeline =
            pipeline(initializationFactory, initializationCallbacks)
        try {
            initializationPipeline.configure(acceptedVideo())
            initializationCallbacks.awaitFailure()
            assertEquals(
                DirectDisplayVideoDecoderFailureReason.BACKEND_INITIALIZATION,
                initializationCallbacks.failures.single().reason,
            )
            assertTrue(initializationCallbacks.configurations.isEmpty())
        } finally {
            initializationPipeline.close()
        }

        val workerCallbacks = RecordingListener()
        val workerFactory = FakeBackendFactory()
        workerFactory.backend.drainFailure = IllegalStateException("bad output")
        val workerPipeline = pipeline(workerFactory, workerCallbacks)
        try {
            workerPipeline.configure(acceptedVideo())
            workerCallbacks.awaitFailure()
            assertEquals(
                DirectDisplayVideoDecoderFailureReason.WORKER_FAILURE,
                workerCallbacks.failures.single().reason,
            )
        } finally {
            workerPipeline.close()
        }
    }

    @Test
    fun listenerAndCallbackExecutorFailuresDoNotEscapeOwnershipCode() {
        val throwingListener =
            object : DirectDisplayVideoDecoderListener {
                override fun onConfigurationReady(configuration: AcceptedVideoConfiguration): Unit = throw IllegalStateException("listener")

                override fun onFirstFrameRendered(frameId: Long): Unit = throw IllegalStateException("listener")

                override fun onTerminalFailure(failure: DirectDisplayVideoDecoderFailure): Unit = throw IllegalStateException("listener")
            }
        val factory = FakeBackendFactory()
        val pipeline = pipeline(factory, throwingListener)
        try {
            pipeline.configure(acceptedVideo())
            assertTrue(factory.created.await(2, TimeUnit.SECONDS))
            factory.render(1)
            assertEquals(
                DirectDisplayVideoConfigureResult.CONFLICT,
                pipeline.configure(acceptedVideo(profile = 77)),
            )
        } finally {
            pipeline.close()
        }

        val rejectingExecutor = Executor { throw IllegalStateException("closed executor") }
        val secondFactory = FakeBackendFactory()
        val second =
            DirectDisplayVideoPipeline(
                DirectDisplayVideoDecoderLimits(),
                rejectingExecutor,
                RecordingListener(),
                secondFactory,
            )
        try {
            assertEquals(
                DirectDisplayVideoConfigureResult.UNSUPPORTED,
                second.configure(acceptedVideo(profile = 0)),
            )
        } finally {
            second.close()
        }
    }

    private fun pipeline(
        factory: FakeBackendFactory,
        listener: DirectDisplayVideoDecoderListener = RecordingListener(),
        limits: DirectDisplayVideoDecoderLimits = DirectDisplayVideoDecoderLimits(),
        nanoTime: () -> Long = System::nanoTime,
    ): DirectDisplayVideoPipeline =
        DirectDisplayVideoPipeline(
            limits,
            Executor(Runnable::run),
            listener,
            factory,
            nanoTime = nanoTime,
        )

    private class RecordingListener : DirectDisplayVideoDecoderListener {
        val configurations: MutableList<AcceptedVideoConfiguration> =
            Collections.synchronizedList(ArrayList())
        val firstFrames: MutableList<Long> =
            Collections.synchronizedList(ArrayList())
        val releasedToSurfaceFrames: MutableList<Long> =
            Collections.synchronizedList(ArrayList())
        val submittedKeyFrames: MutableList<Long> =
            Collections.synchronizedList(ArrayList())
        val failures: MutableList<DirectDisplayVideoDecoderFailure> =
            Collections.synchronizedList(ArrayList())
        val configurationReady = CountDownLatch(1)
        private val keyFrameSubmitted = CountDownLatch(1)
        private val failureLatch = CountDownLatch(1)

        override fun onConfigurationReady(configuration: AcceptedVideoConfiguration) {
            configurations.add(configuration)
            configurationReady.countDown()
        }

        override fun onFirstFrameRendered(frameId: Long) {
            firstFrames.add(frameId)
        }

        override fun onFirstFrameReleasedToSurface(frameId: Long) {
            releasedToSurfaceFrames.add(frameId)
        }

        override fun onKeyFrameSubmitted(frameId: Long) {
            submittedKeyFrames.add(frameId)
            keyFrameSubmitted.countDown()
        }

        override fun onTerminalFailure(failure: DirectDisplayVideoDecoderFailure) {
            failures.add(failure)
            failureLatch.countDown()
        }

        fun awaitFailure() {
            assertTrue(failureLatch.await(2, TimeUnit.SECONDS))
        }

        fun awaitConfiguration() {
            assertTrue(configurationReady.await(2, TimeUnit.SECONDS))
        }

        fun awaitKeyFrameSubmission() {
            assertTrue(keyFrameSubmitted.await(2, TimeUnit.SECONDS))
        }
    }

    private class ManualExecutor : Executor {
        private val callbacks = ArrayDeque<Runnable>()

        @Synchronized
        override fun execute(command: Runnable) {
            callbacks.addLast(command)
        }

        @Synchronized
        fun runNext(): Boolean {
            val callback = callbacks.pollFirst() ?: return false
            callback.run()
            return true
        }

        @Synchronized
        fun hasPending(): Boolean = callbacks.isNotEmpty()
    }

    private class FakeBackendFactory(
        private val createGate: CountDownLatch? = null,
        private val createFailure: Throwable? = null,
    ) : DirectDisplayVideoBackendFactory {
        val backend = FakeBackend()
        val replacementBackend = FakeBackend()
        val created = CountDownLatch(1)
        val createCount = AtomicInteger()
        val formats: MutableList<DirectDisplayVideoFormat> =
            Collections.synchronizedList(ArrayList())
        val surfaceReleaseCallbacks: MutableList<(Long) -> Unit> =
            Collections.synchronizedList(ArrayList())

        @Volatile
        private var surfaceReleaseCallback: ((Long) -> Unit)? = null

        @Volatile
        private var renderCallback: ((Long) -> Unit)? = null

        override fun create(
            format: DirectDisplayVideoFormat,
            onFrameReleasedToSurface: (Long) -> Unit,
            onFrameRendered: (Long) -> Unit,
        ): DirectDisplayVideoBackend {
            val createdIndex = createCount.getAndIncrement()
            createGate?.await(2, TimeUnit.SECONDS)
            createFailure?.let { throw it }
            formats.add(format)
            surfaceReleaseCallback = onFrameReleasedToSurface
            renderCallback = onFrameRendered
            surfaceReleaseCallbacks.add(onFrameReleasedToSurface)
            created.countDown()
            return if (createdIndex == 0) backend else replacementBackend
        }

        fun render(frameId: Long) {
            renderCallback?.invoke(frameId)
        }

        fun releaseToSurface(frameId: Long) {
            surfaceReleaseCallback?.invoke(frameId)
        }
    }

    private class FakeBackend : DirectDisplayVideoBackend {
        val submittedFrameIds: MutableList<Long> =
            Collections.synchronizedList(ArrayList())
        val submittedKeyFrames: MutableList<Boolean> =
            Collections.synchronizedList(ArrayList())
        val submittedBytes: MutableList<ByteArray> =
            Collections.synchronizedList(ArrayList())
        val submitAttempts = AtomicInteger()
        val flushCount = AtomicInteger()
        val closeCount = AtomicInteger()
        val tryAgain = AtomicInteger()
        val firstSubmit = CountDownLatch(1)

        @Volatile
        var submitFailure: Throwable? = null

        @Volatile
        var drainFailure: Throwable? = null

        @Volatile
        var lastOfferedBytes: ByteArray? = null

        @Volatile
        var submitGate: CountDownLatch? = null

        override fun flush() {
            flushCount.incrementAndGet()
        }

        override fun submit(frame: DirectDisplayVideoFrame): DirectDisplayVideoBackendSubmitResult {
            submitAttempts.incrementAndGet()
            lastOfferedBytes = frame.bytes
            firstSubmit.countDown()
            awaitUninterruptibly(submitGate)
            submitFailure?.let { throw it }
            if (tryAgain.get() > 0) {
                tryAgain.decrementAndGet()
                return DirectDisplayVideoBackendSubmitResult.TRY_AGAIN
            }
            submittedFrameIds.add(frame.frameId)
            submittedKeyFrames.add(frame.keyFrame)
            submittedBytes.add(frame.bytes.clone())
            return DirectDisplayVideoBackendSubmitResult.SUBMITTED
        }

        override fun drainOutput() {
            drainFailure?.let { throw it }
        }

        override fun close() {
            closeCount.incrementAndGet()
        }

        fun awaitSubmissions(count: Int) {
            awaitCondition {
                submittedFrameIds.size >= count
            }
        }

        /**
         * Model a vendor call that does not react to Java interruption.
         */
        private fun awaitUninterruptibly(gate: CountDownLatch?) {
            gate ?: return
            var interrupted = false
            while (true) {
                try {
                    gate.await()
                    break
                } catch (_: InterruptedException) {
                    interrupted = true
                }
            }
            if (interrupted) {
                Thread.currentThread().interrupt()
            }
        }
    }

    companion object {
        private fun acceptedVideo(
            codec: QuicVideoCodec = QuicVideoCodec.H264,
            profile: Int = 100,
            bitDepth: Int = 8,
            chroma: QuicVideoChroma = QuicVideoChroma.YUV420,
            dynamicRange: QuicVideoDynamicRange = QuicVideoDynamicRange.SDR,
            width: Int = 1920,
            height: Int = 1080,
            bitrateKbps: Long = 20_000,
            codecConfigurationGeneration: Long = 7,
        ): AcceptedVideoConfiguration =
            AcceptedVideoConfiguration(
                codec,
                profile,
                bitDepth,
                chroma,
                dynamicRange,
                width,
                height,
                60,
                1,
                bitrateKbps,
                0,
                codecConfigurationGeneration,
                0,
                0,
            )

        private fun accessUnit(
            size: Int = 16,
            nalType: Int = 5,
        ): ByteArray {
            require(size >= 5)
            return ByteArray(size) { 0x5a.toByte() }.also {
                it[0] = 0
                it[1] = 0
                it[2] = 0
                it[3] = 1
                it[4] = (0x60 or nalType).toByte()
            }
        }

        private fun assertCleared(bytes: ByteArray) {
            assertTrue(bytes.all { it == 0.toByte() })
        }

        private fun awaitCondition(
            timeoutMillis: Long = 2_000,
            condition: () -> Boolean,
        ) {
            val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis)
            while (!condition()) {
                if (System.nanoTime() >= deadline) {
                    throw AssertionError("condition was not reached before timeout")
                }
                Thread.yield()
            }
        }
    }
}
