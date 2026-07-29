package com.limelight.nvstream.quic.transport

import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * Exercises the Kotlin/native QUIC ownership boundary without loading JNI.
 */
class NativeQuicTransportTest {
    /**
     * Verifies native event order, asynchronous single-thread delivery, generation stamping, and
     * byte ownership on every event shape.
     */
    @Test
    fun callbacksAreSerializedAsynchronouslyWithNativeSequence() {
        val bindings = FakeNativeQuicBindings()
        val callbackThreadNames = Collections.synchronizedList(mutableListOf<String>())
        val callbackEvents = Collections.synchronizedList(mutableListOf<QuicTransportEvent>())
        val copiedExporter = AtomicReference<ByteArray>()
        val copiedPeerSpki = AtomicReference<ByteArray>()
        val copiedStreamData = AtomicReference<ByteArray>()
        val delivered = CountDownLatch(4)
        val callerThread = Thread.currentThread().name
        val transport =
            NativeQuicTransport(
                {
                    callbackThreadNames.add(Thread.currentThread().name)
                    callbackEvents.add(it)
                    when (it) {
                        is QuicTransportEvent.HandshakeComplete -> {
                            copiedExporter.set(it.copyExporter())
                            copiedPeerSpki.set(it.copyPeerSpkiSha256())
                        }
                        is QuicTransportEvent.Stream0Data -> {
                            copiedStreamData.set(it.copyData())
                        }
                        else -> Unit
                    }
                    delivered.countDown()
                },
                bindings,
            )

        val exporter = patternedBytes(32, 1)
        val peerSpki = patternedBytes(32, 33)
        val streamData = byteArrayOf(9, 8, 7, 6)
        try {
            assertTrue(transport.start(validConfig()))
            assertTrue(
                transport.sendStream0(
                    byteArrayOf(1),
                    false,
                    0x1020304050607080L,
                ),
            )
            assertTrue(
                bindings.callback.onHandshakeComplete(
                    QuicNativeStatus.SUCCESS,
                    exporter,
                    peerSpki,
                    1,
                ),
            )
            assertTrue(bindings.callback.onStream0Data(12, streamData, true, false, 2))
            assertTrue(
                bindings.callback.onStream0SendComplete(
                    0x1020304050607080L,
                    QuicNativeStatus.SUCCESS,
                    3,
                ),
            )
            assertTrue(
                bindings.callback.onClosed(
                    QuicNativeStatus.TRANSPORT_FAILURE,
                    77,
                    4,
                ),
            )

            assertArrayEquals(ByteArray(32), exporter)
            assertArrayEquals(ByteArray(32), peerSpki)
            assertArrayEquals(ByteArray(4), streamData)
            assertTrue(delivered.await(5, TimeUnit.SECONDS))

            assertEquals(listOf(1L, 2L, 3L, 4L), callbackEvents.map { it.eventSeq })
            assertTrue(callbackEvents.all { it.generation == transport.generation })
            assertEquals(1, callbackThreadNames.toSet().size)
            assertNotEquals(callerThread, callbackThreadNames.toSet().single())
            assertArrayEquals(patternedBytes(32, 1), copiedExporter.get())
            assertArrayEquals(patternedBytes(32, 33), copiedPeerSpki.get())
            assertArrayEquals(byteArrayOf(9, 8, 7, 6), copiedStreamData.get())

            val handshake = callbackEvents[0] as QuicTransportEvent.HandshakeComplete
            val data = callbackEvents[1] as QuicTransportEvent.Stream0Data
            assertTrue(waitUntilCleared { handshake.copyExporter() })
            assertArrayEquals(ByteArray(32), handshake.copyPeerSpkiSha256())
            assertTrue(waitUntilCleared { data.copyData() })
            assertEquals(12L, data.offset)
            assertTrue(data.fin)
            assertFalse(data.earlyData)

            val send = callbackEvents[2] as QuicTransportEvent.Stream0SendComplete
            assertEquals(0x1020304050607080L, send.tag)
            assertEquals(QuicNativeStatus.SUCCESS, send.status)
            val closed = callbackEvents[3] as QuicTransportEvent.Closed
            assertEquals(QuicNativeStatus.TRANSPORT_FAILURE, closed.status)
            assertEquals(77L, closed.appCode)
        } finally {
            transport.close()
        }
    }

    /**
     * Verifies the event queue is bounded and clears both rejected and shutdown-discarded data
     * without interrupting an application callback already in progress.
     */
    @Test
    fun queueRejectionAndCloseClearOwnedBytes() {
        val bindings = FakeNativeQuicBindings()
        val firstStarted = CountDownLatch(1)
        val releaseFirst = CountDownLatch(1)
        val firstReturned = CountDownLatch(1)
        val firstEvent = AtomicReference<QuicTransportEvent.HandshakeComplete>()
        val transport =
            NativeQuicTransport(
                {
                    if (it is QuicTransportEvent.HandshakeComplete) {
                        firstEvent.set(it)
                        firstStarted.countDown()
                        releaseFirst.await(5, TimeUnit.SECONDS)
                        firstReturned.countDown()
                    }
                },
                bindings,
                eventQueueCapacity = 1,
            )

        val exporter = patternedBytes(32, 1)
        val peerSpki = patternedBytes(32, 33)
        val queuedData = byteArrayOf(4, 5, 6)
        val rejectedData = byteArrayOf(7, 8, 9)
        try {
            assertTrue(
                bindings.callback.onHandshakeComplete(
                    QuicNativeStatus.SUCCESS,
                    exporter,
                    peerSpki,
                    1,
                ),
            )
            assertTrue(firstStarted.await(5, TimeUnit.SECONDS))
            assertTrue(bindings.callback.onStream0Data(0, queuedData, false, false, 2))
            assertFalse(bindings.callback.onStream0Data(3, rejectedData, false, false, 3))

            assertArrayEquals(ByteArray(3), queuedData)
            assertArrayEquals(ByteArray(3), rejectedData)
            transport.close(19)
            assertTrue(bindings.callback.onStream0SendComplete(1, QuicNativeStatus.SUCCESS, 4))
            assertFalse(Thread.currentThread().isInterrupted)

            releaseFirst.countDown()
            assertTrue(firstReturned.await(5, TimeUnit.SECONDS))
            assertTrue(waitUntilCleared { firstEvent.get().copyExporter() })
            assertEquals(1, bindings.closeCalls.get())
            assertEquals(1, bindings.releaseCalls.get())
            assertEquals(0x1004L, bindings.lastCloseCode)
        } finally {
            releaseFirst.countDown()
            transport.close()
        }
    }

    /**
     * Verifies an obsolete callback proxy cannot publish into a replacement generation and clears
     * all sensitive callback inputs.
     */
    @Test
    fun releasedGenerationRejectsAndClearsLateCallbacks() {
        val oldBindings = FakeNativeQuicBindings()
        val oldDeliveries = AtomicInteger()
        val oldTransport =
            NativeQuicTransport(
                { oldDeliveries.incrementAndGet() },
                oldBindings,
            )
        val oldGeneration = oldTransport.generation
        oldTransport.close()

        val replacementBindings = FakeNativeQuicBindings()
        val replacementDelivered = CountDownLatch(1)
        val replacementTransport =
            NativeQuicTransport(
                { replacementDelivered.countDown() },
                replacementBindings,
            )
        val lateExporter = patternedBytes(32, 1)
        val latePeerSpki = patternedBytes(32, 33)
        try {
            assertNotEquals(oldGeneration, replacementTransport.generation)
            assertTrue(
                oldBindings.callback.onHandshakeComplete(
                    QuicNativeStatus.SUCCESS,
                    lateExporter,
                    latePeerSpki,
                    1,
                ),
            )
            assertArrayEquals(ByteArray(32), lateExporter)
            assertArrayEquals(ByteArray(32), latePeerSpki)
            assertEquals(0, oldDeliveries.get())

            assertTrue(replacementTransport.start(validConfig()))
            assertTrue(replacementTransport.sendStream0(byteArrayOf(1), false, 5))
            assertTrue(
                replacementBindings.callback.onStream0SendComplete(
                    5,
                    QuicNativeStatus.SUCCESS,
                    1,
                ),
            )
            assertTrue(replacementDelivered.await(5, TimeUnit.SECONDS))
        } finally {
            replacementTransport.close()
        }
    }

    /**
     * Verifies a sequence gap permanently fails the callback proxy closed.
     */
    @Test
    fun eventSequenceGapFailsClosed() {
        val bindings = FakeNativeQuicBindings()
        val deliveries = AtomicInteger()
        val transport =
            NativeQuicTransport(
                { deliveries.incrementAndGet() },
                bindings,
            )
        val skippedData = byteArrayOf(1, 2, 3)
        val laterExporter = patternedBytes(32, 1)
        val laterPeerSpki = patternedBytes(32, 33)
        try {
            assertFalse(bindings.callback.onStream0Data(0, skippedData, false, false, 2))
            assertArrayEquals(ByteArray(3), skippedData)
            assertTrue(
                bindings.callback.onHandshakeComplete(
                    QuicNativeStatus.SUCCESS,
                    laterExporter,
                    laterPeerSpki,
                    1,
                ),
            )
            assertArrayEquals(ByteArray(32), laterExporter)
            assertArrayEquals(ByteArray(32), laterPeerSpki)
            Thread.sleep(100)
            assertEquals(0, deliveries.get())
            assertEquals(1, bindings.closeCalls.get())
            assertEquals(1, bindings.releaseCalls.get())
            assertEquals(0x1001L, bindings.lastCloseCode)
        } finally {
            transport.close()
        }
    }

    /**
     * Verifies outbound arguments are copied and cleared, while caller-owned arrays remain intact.
     */
    @Test
    fun outboundNativeArgumentsAreCopiedAndCleared() {
        val bindings = FakeNativeQuicBindings()
        val transport = NativeQuicTransport({}, bindings)
        val callerPin = patternedBytes(32, 11)
        val callerData = byteArrayOf(3, 1, 4, 1, 5)
        val config =
            QuicTransportConfig(
                "host.example",
                47989,
                QuicTransportProfile.STREAMING,
                callerPin,
            )
        try {
            assertTrue(transport.start(config))
            assertEquals("host.example", bindings.lastHost)
            assertEquals(47989, bindings.lastPort)
            assertEquals(1, bindings.lastProfile)
            assertNotNull(bindings.lastPinReference)
            assertArrayEquals(ByteArray(32), bindings.lastPinReference)
            assertArrayEquals(patternedBytes(32, 11), callerPin)
            assertArrayEquals(patternedBytes(32, 11), config.getExpectedHostSpkiSha256())

            assertTrue(transport.sendStream0(callerData, false, 99))
            assertNotNull(bindings.lastDataReference)
            assertArrayEquals(ByteArray(5), bindings.lastDataReference)
            assertArrayEquals(byteArrayOf(3, 1, 4, 1, 5), callerData)
            assertEquals(99L, bindings.lastTag)
            assertFalse(bindings.lastFin)
            assertTrue(transport.promote())
        } finally {
            transport.close()
        }
    }

    /**
     * Verifies the synchronous TLS certificate callback consumes and clears both JNI arrays.
     */
    @Test
    fun certificateVerificationCallbackClearsNativeArrays() {
        val bindings = FakeNativeQuicBindings()
        val transport = NativeQuicTransport({}, bindings)
        val malformedCertificate = byteArrayOf(1, 2, 3)
        val expectedPin = patternedBytes(32, 7)

        try {
            assertEquals(
                QuicNativeStatus.TLS_FAILURE,
                bindings.callback.verifyPeerCertificate(
                    malformedCertificate,
                    expectedPin,
                ),
            )
            assertArrayEquals(ByteArray(3), malformedCertificate)
            assertArrayEquals(ByteArray(32), expectedPin)
        } finally {
            transport.close()
        }
    }

    /**
     * Verifies close and its release alias invoke each native lifecycle operation exactly once.
     */
    @Test
    fun closeAndReleaseAreIdempotent() {
        val bindings = FakeNativeQuicBindings()
        val transport = NativeQuicTransport({}, bindings)

        transport.close(123)
        transport.close(456)
        transport.release()
        transport.close()

        assertEquals(1, bindings.closeCalls.get())
        assertEquals(1, bindings.releaseCalls.get())
        assertEquals(123, bindings.lastCloseCode)
        assertFalse(transport.start(validConfig()))
        assertFalse(transport.sendStream0(byteArrayOf(1), false, 1))
        assertFalse(transport.promote())
    }

    /**
     * Verifies callbacks delivered synchronously inside native close are cleared and acknowledged
     * without replacing the owner's normal close code.
     */
    @Test
    fun ownerCloseAcknowledgesSynchronousLateCallbacksWithoutCodeDrift() {
        val bindings = FakeNativeQuicBindings()
        val deliveries = AtomicInteger()
        val transport =
            NativeQuicTransport(
                { deliveries.incrementAndGet() },
                bindings,
            )
        val exporter = patternedBytes(32, 1)
        val peerSpki = patternedBytes(32, 33)
        val streamData = byteArrayOf(7, 8, 9)

        assertTrue(transport.start(validConfig()))
        assertTrue(transport.sendStream0(byteArrayOf(1), false, 7))
        bindings.closeAction = {
            assertTrue(
                bindings.callback.onHandshakeComplete(
                    QuicNativeStatus.SUCCESS,
                    exporter,
                    peerSpki,
                    1,
                ),
            )
            assertTrue(bindings.callback.onStream0Data(0, streamData, false, false, 2))
            assertTrue(
                bindings.callback.onStream0SendComplete(
                    7,
                    QuicNativeStatus.CANCELLED,
                    3,
                ),
            )
            assertTrue(
                bindings.callback.onClosed(
                    QuicNativeStatus.CANCELLED,
                    0x1000,
                    4,
                ),
            )
        }

        transport.close(0x1000)

        assertArrayEquals(ByteArray(32), exporter)
        assertArrayEquals(ByteArray(32), peerSpki)
        assertArrayEquals(ByteArray(3), streamData)
        assertEquals(0, deliveries.get())
        assertEquals(1, bindings.closeCalls.get())
        assertEquals(1, bindings.releaseCalls.get())
        assertEquals(0x1000L, bindings.lastCloseCode)
    }

    /**
     * Verifies native release still runs if native close reports a non-fatal failure.
     */
    @Test
    fun nativeCloseFailureStillReleasesExactlyOnce() {
        val bindings = FakeNativeQuicBindings()
        bindings.closeFailure = IllegalStateException("native close failed")
        val transport = NativeQuicTransport({}, bindings)

        try {
            transport.close(9)
            fail("close should propagate the native failure")
        } catch (failure: IllegalStateException) {
            assertEquals("native close failed", failure.message)
        }
        transport.close()

        assertEquals(1, bindings.closeCalls.get())
        assertEquals(1, bindings.releaseCalls.get())
    }

    /**
     * Verifies malformed handshake buffers are rejected and overwritten before returning to JNI.
     */
    @Test
    fun malformedHandshakeMaterialIsRejectedAndCleared() {
        val bindings = FakeNativeQuicBindings()
        val transport = NativeQuicTransport({}, bindings)
        val exporter = patternedBytes(31, 1)
        val peerSpki = patternedBytes(32, 33)
        try {
            assertFalse(
                bindings.callback.onHandshakeComplete(
                    QuicNativeStatus.SUCCESS,
                    exporter,
                    peerSpki,
                    1,
                ),
            )
            assertArrayEquals(ByteArray(31), exporter)
            assertArrayEquals(ByteArray(32), peerSpki)
            assertEquals(1, bindings.closeCalls.get())
            assertEquals(1, bindings.releaseCalls.get())
            assertEquals(0x1001L, bindings.lastCloseCode)
        } finally {
            transport.close()
        }
    }

    /**
     * Verifies a non-fatal listener failure fail-closes exactly once, discards queued events, and
     * clears sensitive input from every later rejected callback.
     */
    @Test
    fun listenerFailureFailsClosedAndRejectsLaterCallbacks() {
        val bindings = FakeNativeQuicBindings()
        val callbackCount = AtomicInteger()
        val firstStarted = CountDownLatch(1)
        val allowFailure = CountDownLatch(1)
        val transport =
            NativeQuicTransport(
                {
                    callbackCount.incrementAndGet()
                    firstStarted.countDown()
                    allowFailure.await(5, TimeUnit.SECONDS)
                    throw IllegalStateException("actor failed")
                },
                bindings,
                eventQueueCapacity = 1,
            )
        val queuedData = byteArrayOf(1, 2, 3, 4)
        val lateExporter = patternedBytes(32, 1)
        val latePeerSpki = patternedBytes(32, 33)
        try {
            assertTrue(transport.start(validConfig()))
            assertTrue(transport.sendStream0(byteArrayOf(1), false, 1))
            assertTrue(
                bindings.callback.onStream0SendComplete(
                    1,
                    QuicNativeStatus.SUCCESS,
                    1,
                ),
            )
            assertTrue(firstStarted.await(5, TimeUnit.SECONDS))
            assertTrue(
                bindings.callback.onStream0Data(
                    0,
                    queuedData,
                    false,
                    false,
                    2,
                ),
            )
            assertArrayEquals(ByteArray(4), queuedData)

            allowFailure.countDown()
            assertTrue(bindings.releaseCompleted.await(5, TimeUnit.SECONDS))
            assertEquals(1, bindings.closeCalls.get())
            assertEquals(1, bindings.releaseCalls.get())
            assertEquals(0x1004L, bindings.lastCloseCode)

            assertTrue(
                bindings.callback.onHandshakeComplete(
                    QuicNativeStatus.SUCCESS,
                    lateExporter,
                    latePeerSpki,
                    3,
                ),
            )
            assertArrayEquals(ByteArray(32), lateExporter)
            assertArrayEquals(ByteArray(32), latePeerSpki)
            Thread.sleep(100)
            assertEquals(1, callbackCount.get())

            transport.close()
            transport.release()
            assertEquals(1, bindings.closeCalls.get())
            assertEquals(1, bindings.releaseCalls.get())
        } finally {
            allowFailure.countDown()
            transport.close()
        }
    }

    /**
     * Verifies a callback on another native thread can fail-close while native start is still
     * blocked, without waiting on the Java serialization lock or releasing the handle twice.
     */
    @Test
    fun callbackFailureDoesNotDeadlockWithBlockedNativeStart() {
        val bindings = FakeNativeQuicBindings()
        val startEntered = CountDownLatch(1)
        val allowStartReturn = CountDownLatch(1)
        val startResult = AtomicReference<Boolean>()
        bindings.startAction = {
            startEntered.countDown()
            allowStartReturn.await(5, TimeUnit.SECONDS)
        }
        val transport = NativeQuicTransport({}, bindings)
        val starter =
            Thread {
                startResult.set(transport.start(validConfig()))
            }
        val malformed = patternedBytes(31, 1)
        val peerSpki = patternedBytes(32, 33)
        try {
            starter.start()
            assertTrue(startEntered.await(5, TimeUnit.SECONDS))

            val callbackReturned = CountDownLatch(1)
            val callbackThread =
                Thread {
                    assertFalse(
                        bindings.callback.onHandshakeComplete(
                            QuicNativeStatus.SUCCESS,
                            malformed,
                            peerSpki,
                            1,
                        ),
                    )
                    callbackReturned.countDown()
                }
            callbackThread.start()
            assertTrue(
                "callback-side close must not wait for nativeStart",
                callbackReturned.await(2, TimeUnit.SECONDS),
            )
            callbackThread.join(5_000)
            assertFalse(callbackThread.isAlive)
            assertEquals(1, bindings.closeCalls.get())
            assertEquals(1, bindings.releaseCalls.get())
            assertArrayEquals(ByteArray(31), malformed)
            assertArrayEquals(ByteArray(32), peerSpki)

            allowStartReturn.countDown()
            starter.join(5_000)
            assertFalse(starter.isAlive)
            assertFalse(startResult.get())
        } finally {
            allowStartReturn.countDown()
            starter.join(5_000)
            transport.close()
        }
    }

    /**
     * Verifies the callback byte budget includes the listener's currently running event and
     * rejected payloads are overwritten before a resource-limit fail-close returns.
     */
    @Test
    fun callbackByteBudgetIncludesRunningDelivery() {
        val bindings = FakeNativeQuicBindings()
        val firstStarted = CountDownLatch(1)
        val releaseFirst = CountDownLatch(1)
        val firstReturned = CountDownLatch(1)
        val firstEvent = AtomicReference<QuicTransportEvent.Stream0Data>()
        val transport =
            NativeQuicTransport(
                {
                    if (it is QuicTransportEvent.Stream0Data) {
                        firstEvent.set(it)
                        firstStarted.countDown()
                        releaseFirst.await(5, TimeUnit.SECONDS)
                        firstReturned.countDown()
                    }
                },
                bindings,
                eventQueueCapacity = 4,
                eventByteBudget = 64,
            )
        val runningBytes = patternedBytes(64, 1)
        val rejectedBytes = byteArrayOf(9)
        try {
            assertTrue(transport.start(validConfig()))
            assertTrue(
                bindings.callback.onStream0Data(
                    0,
                    runningBytes,
                    false,
                    false,
                    1,
                ),
            )
            assertTrue(firstStarted.await(5, TimeUnit.SECONDS))

            assertFalse(
                bindings.callback.onStream0Data(
                    64,
                    rejectedBytes,
                    false,
                    false,
                    2,
                ),
            )
            assertArrayEquals(ByteArray(64), runningBytes)
            assertArrayEquals(ByteArray(1), rejectedBytes)
            assertTrue(bindings.releaseCompleted.await(5, TimeUnit.SECONDS))
            assertEquals(1, bindings.closeCalls.get())
            assertEquals(1, bindings.releaseCalls.get())
            assertEquals(0x1004L, bindings.lastCloseCode)

            releaseFirst.countDown()
            assertTrue(firstReturned.await(5, TimeUnit.SECONDS))
            assertTrue(waitUntilCleared { firstEvent.get().copyData() })
        } finally {
            releaseFirst.countDown()
            transport.close()
        }
    }

    /**
     * Verifies delivered callback bytes are released exactly once and can be reused by a later
     * full-budget event. A zero-byte send completion provides an executor-ordering barrier.
     */
    @Test
    fun callbackByteBudgetIsReusableAfterDelivery() {
        val bindings = FakeNativeQuicBindings()
        val completionDelivered = CountDownLatch(1)
        val secondDataDelivered = CountDownLatch(1)
        val transport =
            NativeQuicTransport(
                {
                    when (it.eventSeq) {
                        2L -> completionDelivered.countDown()
                        3L -> secondDataDelivered.countDown()
                    }
                },
                bindings,
                eventByteBudget = 64,
            )
        val firstBytes = patternedBytes(64, 1)
        val secondBytes = patternedBytes(64, 65)
        try {
            assertTrue(transport.start(validConfig()))
            assertTrue(transport.sendStream0(byteArrayOf(1), false, 7))
            assertTrue(bindings.callback.onStream0Data(0, firstBytes, false, false, 1))
            assertTrue(
                bindings.callback.onStream0SendComplete(
                    7,
                    QuicNativeStatus.SUCCESS,
                    2,
                ),
            )
            assertTrue(completionDelivered.await(5, TimeUnit.SECONDS))

            assertTrue(bindings.callback.onStream0Data(64, secondBytes, true, false, 3))
            assertTrue(secondDataDelivered.await(5, TimeUnit.SECONDS))
            assertArrayEquals(ByteArray(64), firstBytes)
            assertArrayEquals(ByteArray(64), secondBytes)
        } finally {
            transport.close()
        }
    }

    /**
     * Verifies the Kotlin receive boundary accepts one exact Control chunk and rejects and clears
     * any larger JNI callback as a protocol violation.
     */
    @Test
    fun streamReceiveChunkHasStrictControlBoundary() {
        val bindings = FakeNativeQuicBindings()
        val delivered = CountDownLatch(1)
        val copied = AtomicReference<ByteArray>()
        val transport =
            NativeQuicTransport(
                {
                    if (it is QuicTransportEvent.Stream0Data) {
                        copied.set(it.copyData())
                        delivered.countDown()
                    }
                },
                bindings,
            )
        val maximum = patternedBytes(64 * 1024, 1)
        val oversized = ByteArray(64 * 1024 + 1) { 7 }
        try {
            assertTrue(transport.start(validConfig()))
            assertTrue(bindings.callback.onStream0Data(0, maximum, false, false, 1))
            assertTrue(delivered.await(5, TimeUnit.SECONDS))
            assertArrayEquals(patternedBytes(64 * 1024, 1), copied.get())
            assertArrayEquals(ByteArray(64 * 1024), maximum)

            assertFalse(
                bindings.callback.onStream0Data(
                    64 * 1024L,
                    oversized,
                    false,
                    false,
                    2,
                ),
            )
            assertArrayEquals(ByteArray(64 * 1024 + 1), oversized)
            assertEquals(1, bindings.closeCalls.get())
            assertEquals(1, bindings.releaseCalls.get())
            assertEquals(0x1001L, bindings.lastCloseCode)
        } finally {
            transport.close()
        }
    }

    /**
     * Verifies outbound Control sends admit one maximum payload plus its canonical envelope while
     * rejecting the next byte without changing the caller's ownership.
     */
    @Test
    fun streamSendChunkHasStrictControlBoundary() {
        val bindings = FakeNativeQuicBindings()
        val transport = NativeQuicTransport({}, bindings)
        val maximum = patternedBytes(65_560, 1)
        val oversized = patternedBytes(65_561, 1)
        try {
            assertTrue(transport.start(validConfig()))
            assertTrue(transport.sendStream0(maximum, false, 1))
            assertArrayEquals(patternedBytes(65_560, 1), maximum)

            try {
                transport.sendStream0(oversized, false, 2)
                fail("oversized Control send should be rejected")
            } catch (_: IllegalArgumentException) {
                // Expected validation failure before copying or entering native code.
            }
            assertArrayEquals(patternedBytes(65_561, 1), oversized)
        } finally {
            transport.close()
        }
    }

    /**
     * Verifies Kotlin bounds the count of native-owned sends and releases one reservation only
     * after its matching completion callback.
     */
    @Test
    fun outboundSendCountIsBoundedUntilCompletion() {
        val bindings = FakeNativeQuicBindings()
        val transport = NativeQuicTransport({}, bindings)
        try {
            assertTrue(transport.start(validConfig()))
            repeat(32) { tag ->
                assertTrue(transport.sendStream0(byteArrayOf(tag.toByte()), false, tag.toLong()))
            }
            assertFalse(transport.sendStream0(byteArrayOf(1), false, 0))
            assertFalse(transport.sendStream0(byteArrayOf(1), false, 32))

            assertTrue(
                bindings.callback.onStream0SendComplete(
                    0,
                    QuicNativeStatus.SUCCESS,
                    1,
                ),
            )
            assertTrue(transport.sendStream0(byteArrayOf(1), false, 32))
        } finally {
            transport.close()
        }
    }

    /**
     * Verifies Kotlin bounds aggregate native-owned send bytes independently of the send count.
     */
    @Test
    fun outboundSendBytesAreBoundedUntilCompletion() {
        val bindings = FakeNativeQuicBindings()
        val transport = NativeQuicTransport({}, bindings)
        val maximumChunk = ByteArray(64 * 1024) { 1 }
        try {
            assertTrue(transport.start(validConfig()))
            repeat(8) { tag ->
                assertTrue(transport.sendStream0(maximumChunk, false, tag.toLong()))
            }
            assertFalse(transport.sendStream0(byteArrayOf(1), false, 8))
        } finally {
            transport.close()
        }
    }

    /**
     * Verifies an unknown or duplicate native send completion is a fail-closed protocol error.
     */
    @Test
    fun duplicateSendCompletionFailsClosed() {
        val bindings = FakeNativeQuicBindings()
        val delivered = CountDownLatch(1)
        val transport =
            NativeQuicTransport(
                { delivered.countDown() },
                bindings,
            )
        try {
            assertTrue(transport.start(validConfig()))
            assertTrue(transport.sendStream0(byteArrayOf(1), false, 11))
            assertTrue(
                bindings.callback.onStream0SendComplete(
                    11,
                    QuicNativeStatus.SUCCESS,
                    1,
                ),
            )
            assertTrue(delivered.await(5, TimeUnit.SECONDS))

            assertFalse(
                bindings.callback.onStream0SendComplete(
                    11,
                    QuicNativeStatus.SUCCESS,
                    2,
                ),
            )
            assertEquals(1, bindings.closeCalls.get())
            assertEquals(1, bindings.releaseCalls.get())
            assertEquals(0x1001L, bindings.lastCloseCode)
        } finally {
            transport.close()
        }
    }

    private fun validConfig(): QuicTransportConfig =
        QuicTransportConfig(
            "127.0.0.1",
            47989,
            QuicTransportProfile.PAIRING,
            ByteArray(32) { 1 },
        )

    private fun patternedBytes(
        size: Int,
        start: Int,
    ): ByteArray = ByteArray(size) { (start + it).toByte() }

    private fun waitUntilCleared(copy: () -> ByteArray): Boolean {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (System.nanoTime() - deadline < 0) {
            if (copy().all { it == 0.toByte() }) {
                return true
            }
            Thread.yield()
        }
        return false
    }

    /**
     * Records native calls and exposes the callback proxy to deterministic JVM tests.
     */
    private class FakeNativeQuicBindings : NativeQuicBindings {
        lateinit var callback: NativeQuicTransport.CallbackProxy
        var createdGeneration = 0L
        var lastHost: String? = null
        var lastPort = 0
        var lastProfile = -1
        var lastPinReference: ByteArray? = null
        var lastDataReference: ByteArray? = null
        var lastFin = false
        var lastTag = 0L
        var lastCloseCode = -1L
        var closeFailure: Throwable? = null
        var closeAction: (() -> Unit)? = null
        var startAction: (() -> Unit)? = null
        val closeCalls = AtomicInteger()
        val releaseCalls = AtomicInteger()
        val releaseCompleted = CountDownLatch(1)

        override fun create(
            callback: NativeQuicTransport.CallbackProxy,
            generation: Long,
        ): Long {
            this.callback = callback
            createdGeneration = generation
            return 0x12345678L
        }

        override fun start(
            handle: Long,
            host: String,
            port: Int,
            profile: Int,
            expectedHostSpkiSha256: ByteArray,
        ): Boolean {
            assertEquals(0x12345678L, handle)
            lastHost = host
            lastPort = port
            lastProfile = profile
            lastPinReference = expectedHostSpkiSha256
            startAction?.invoke()
            return true
        }

        override fun sendStream0(
            handle: Long,
            data: ByteArray,
            fin: Boolean,
            tag: Long,
        ): Boolean {
            assertEquals(0x12345678L, handle)
            lastDataReference = data
            lastFin = fin
            lastTag = tag
            return true
        }

        override fun promote(handle: Long): Boolean {
            assertEquals(0x12345678L, handle)
            return true
        }

        override fun close(
            handle: Long,
            appCode: Long,
        ) {
            assertEquals(0x12345678L, handle)
            closeCalls.incrementAndGet()
            lastCloseCode = appCode
            closeAction?.invoke()
            closeFailure?.let { throw it }
        }

        override fun release(handle: Long) {
            assertEquals(0x12345678L, handle)
            releaseCalls.incrementAndGet()
            releaseCompleted.countDown()
        }
    }
}
