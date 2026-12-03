package com.limelight.nvstream.quic.transport

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * Exercises the Kotlin/native QUIC ownership boundary without loading JNI.
 */
class NativeQuicTransportTest {
    /**
     * Verifies invalid Early Admission inputs are rejected before any caller bytes are copied or
     * modified by construction.
     */
    @Test
    fun earlyAdmissionAttemptValidatesBeforeCloning() {
        val ticket = byteArrayOf(1, 2, 3)
        val shortHello = patternedBytes(74, 9)
        try {
            QuicEarlyAdmissionAttempt(ticket, shortHello)
            fail("short Early Hello should be rejected")
        } catch (_: IllegalArgumentException) {
            // Expected validation before construction takes ownership.
        }
        assertArrayEquals(byteArrayOf(1, 2, 3), ticket)
        assertArrayEquals(patternedBytes(74, 9), shortHello)
    }

    /**
     * Verifies Streaming alone can pre-stage one Early Hello and every temporary native-call
     * array is overwritten without modifying the caller-owned attempt.
     */
    @Test
    fun earlyAdmissionStartIsStreamingOnlyAndClearsNativeCopies() {
        val bindings = FakeNativeQuicBindings()
        val transport = NativeQuicTransport({}, bindings)
        val ticket = byteArrayOf(1, 2, 3)
        val earlyHello = patternedBytes(75, 17)
        val attempt = QuicEarlyAdmissionAttempt(ticket, earlyHello)
        try {
            val streamingConfig =
                QuicTransportConfig(
                    "host.example",
                    47989,
                    QuicTransportProfile.STREAMING,
                    patternedBytes(32, 11),
                )
            assertTrue(transport.startWithEarlyAdmission(streamingConfig, attempt))
            assertEquals(1, bindings.startCalls.get())
            assertArrayEquals(ByteArray(3), bindings.lastTicketReference)
            assertArrayEquals(ByteArray(75), bindings.lastEarlyHelloReference)
            assertArrayEquals(ticket, attempt.copyTicket())
            assertArrayEquals(earlyHello, attempt.copyEarlyHello())

            val pairBindings = FakeNativeQuicBindings()
            val pairTransport = NativeQuicTransport({}, pairBindings)
            val pairAttempt = QuicEarlyAdmissionAttempt(ticket, earlyHello)
            try {
                val pairConfig =
                    QuicTransportConfig(
                        "host.example",
                        47989,
                        QuicTransportProfile.PAIRING,
                        patternedBytes(32, 11),
                    )
                assertFalse(pairTransport.startWithEarlyAdmission(pairConfig, pairAttempt))
                assertEquals(0, pairBindings.startCalls.get())
            } finally {
                pairAttempt.close()
                pairTransport.close()
            }
        } finally {
            attempt.close()
            transport.close()
        }
    }

    /**
     * Verifies resumed identity metadata and the following bounded ticket retain strict callback
     * sequence and independent zeroizing ownership.
     */
    @Test
    fun resumedHandshakePrecedesOwnedResumptionTicket() {
        val bindings = FakeNativeQuicBindings()
        val events = Collections.synchronizedList(mutableListOf<QuicTransportEvent>())
        val delivered = CountDownLatch(2)
        val copiedTicket = AtomicReference<ByteArray>()
        val transport =
            NativeQuicTransport(
                {
                    events.add(it)
                    if (it is QuicTransportEvent.ResumptionTicket) {
                        copiedTicket.set(it.copyTicket())
                    }
                    delivered.countDown()
                },
                bindings,
            )
        val exporter = patternedBytes(32, 1)
        val pin = patternedBytes(32, 33)
        val ticket = byteArrayOf(7, 8, 9)
        try {
            assertTrue(transport.start(validConfig()))
            assertTrue(
                bindings.callback.onHandshakeComplete(
                    QuicNativeStatus.SUCCESS,
                    exporter,
                    pin,
                    true,
                    1,
                ),
            )
            assertTrue(bindings.callback.onResumptionTicket(ticket, 2))
            assertArrayEquals(ByteArray(32), exporter)
            assertArrayEquals(ByteArray(32), pin)
            assertArrayEquals(ByteArray(3), ticket)
            assertTrue(delivered.await(5, TimeUnit.SECONDS))

            assertTrue(events[0] is QuicTransportEvent.HandshakeComplete)
            assertTrue((events[0] as QuicTransportEvent.HandshakeComplete).resumed)
            assertTrue(events[1] is QuicTransportEvent.ResumptionTicket)
            assertArrayEquals(byteArrayOf(7, 8, 9), copiedTicket.get())
            val deliveredTicket = events[1] as QuicTransportEvent.ResumptionTicket
            assertTrue(waitUntilCleared { deliveredTicket.copyTicket() })
        } finally {
            transport.close()
        }
    }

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

                        else -> {
                            Unit
                        }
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
                    false,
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
        val terminal = AtomicReference<QuicTransportEvent.Closed>()
        val terminalDelivered = CountDownLatch(1)
        val transport =
            NativeQuicTransport(
                {
                    if (it is QuicTransportEvent.HandshakeComplete) {
                        firstEvent.set(it)
                        firstStarted.countDown()
                        releaseFirst.await(5, TimeUnit.SECONDS)
                        firstReturned.countDown()
                    } else if (it is QuicTransportEvent.Closed) {
                        terminal.set(it)
                        terminalDelivered.countDown()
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
                    false,
                    1,
                ),
            )
            assertTrue(firstStarted.await(5, TimeUnit.SECONDS))
            assertTrue(bindings.callback.onStream0Data(0, queuedData, false, false, 2))
            val rejectedResult = AtomicReference<Boolean>()
            val rejectedThread =
                Thread {
                    rejectedResult.set(
                        bindings.callback.onStream0Data(
                            3,
                            rejectedData,
                            false,
                            false,
                            3,
                        ),
                    )
                }
            rejectedThread.start()

            assertArrayEquals(ByteArray(3), queuedData)
            assertTrue(
                waitUntil {
                    rejectedThread.state == Thread.State.BLOCKED
                },
            )
            releaseFirst.countDown()
            rejectedThread.join(5_000)
            assertFalse(rejectedThread.isAlive)
            assertFalse(rejectedResult.get())
            assertTrue(terminalDelivered.await(5, TimeUnit.SECONDS))
            assertEquals(QuicNativeStatus.TRANSPORT_FAILURE, terminal.get().status)
            assertEquals(0x1004L, terminal.get().appCode)
            assertArrayEquals(ByteArray(3), rejectedData)
            assertTrue(bindings.callback.onStream0SendComplete(1, QuicNativeStatus.SUCCESS, 4))
            assertFalse(Thread.currentThread().isInterrupted)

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
                    false,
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
        val terminal = AtomicReference<QuicTransportEvent.Closed>()
        val terminalDelivered = CountDownLatch(1)
        val transport =
            NativeQuicTransport(
                {
                    if (it is QuicTransportEvent.Closed) {
                        terminal.set(it)
                        terminalDelivered.countDown()
                    }
                },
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
                    false,
                    1,
                ),
            )
            assertArrayEquals(ByteArray(32), laterExporter)
            assertArrayEquals(ByteArray(32), laterPeerSpki)
            assertTrue(terminalDelivered.await(5, TimeUnit.SECONDS))
            assertEquals(1L, terminal.get().eventSeq)
            assertEquals(QuicNativeStatus.PROTOCOL_FAILURE, terminal.get().status)
            assertEquals(0x1001L, terminal.get().appCode)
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
                    false,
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
     * Verifies a protocol failure racing a native terminal callback cannot publish a second
     * synthetic terminal event.
     */
    @Test
    fun nativeAndSyntheticTerminalRacePublishesExactlyOneClosedEvent() {
        val bindings = FakeNativeQuicBindings()
        val nativeTerminalEntered = CountDownLatch(1)
        val releaseNativeTerminal = CountDownLatch(1)
        val closedEvents = AtomicInteger()
        val transport =
            NativeQuicTransport(
                {
                    if (it is QuicTransportEvent.Closed) {
                        closedEvents.incrementAndGet()
                        nativeTerminalEntered.countDown()
                        releaseNativeTerminal.await(5, TimeUnit.SECONDS)
                    }
                },
                bindings,
            )
        val malformedExporter = patternedBytes(31, 1)
        val peerSpki = patternedBytes(32, 33)
        try {
            assertTrue(transport.start(validConfig()))
            assertTrue(
                bindings.callback.onClosed(
                    QuicNativeStatus.TRANSPORT_FAILURE,
                    77,
                    1,
                ),
            )
            assertTrue(nativeTerminalEntered.await(5, TimeUnit.SECONDS))

            val failureReturned = CountDownLatch(1)
            val failureResult = AtomicReference<Boolean>()
            val failureThread =
                Thread {
                    failureResult.set(
                        bindings.callback.onHandshakeComplete(
                            QuicNativeStatus.SUCCESS,
                            malformedExporter,
                            peerSpki,
                            false,
                            2,
                        ),
                    )
                    failureReturned.countDown()
                }
            failureThread.start()
            assertTrue(failureReturned.await(5, TimeUnit.SECONDS))
            releaseNativeTerminal.countDown()
            failureThread.join(5_000)
            assertFalse(failureThread.isAlive)
            assertFalse(failureResult.get())

            assertArrayEquals(ByteArray(31), malformedExporter)
            assertArrayEquals(ByteArray(32), peerSpki)
            assertEquals(1, closedEvents.get())
            assertEquals(1, bindings.closeCalls.get())
            assertEquals(1, bindings.releaseCalls.get())
        } finally {
            releaseNativeTerminal.countDown()
            transport.close()
        }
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
                    false,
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
        val terminal = AtomicReference<QuicTransportEvent.Closed>()
        val terminalDelivered = CountDownLatch(1)
        val transport =
            NativeQuicTransport(
                {
                    if (callbackCount.incrementAndGet() == 1) {
                        firstStarted.countDown()
                        allowFailure.await(5, TimeUnit.SECONDS)
                        throw IllegalStateException("actor failed")
                    }
                    if (it is QuicTransportEvent.Closed) {
                        terminal.set(it)
                        terminalDelivered.countDown()
                    }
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
            assertTrue(terminalDelivered.await(5, TimeUnit.SECONDS))
            assertTrue(bindings.releaseCompleted.await(5, TimeUnit.SECONDS))
            assertEquals(3L, terminal.get().eventSeq)
            assertEquals(QuicNativeStatus.TRANSPORT_FAILURE, terminal.get().status)
            assertEquals(0x1004L, terminal.get().appCode)
            assertEquals(1, bindings.closeCalls.get())
            assertEquals(1, bindings.releaseCalls.get())
            assertEquals(0x1004L, bindings.lastCloseCode)

            assertTrue(
                bindings.callback.onHandshakeComplete(
                    QuicNativeStatus.SUCCESS,
                    lateExporter,
                    latePeerSpki,
                    false,
                    3,
                ),
            )
            assertArrayEquals(ByteArray(32), lateExporter)
            assertArrayEquals(ByteArray(32), latePeerSpki)
            assertEquals(2, callbackCount.get())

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
                            false,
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

    @Test
    fun blockedCursorFloodKeepsControlCapacityAndNativeSequenceOrder() {
        val bindings = FakeNativeQuicBindings()
        val entered = CountDownLatch(1)
        val unblock = CountDownLatch(1)
        val delivered = CountDownLatch(4)
        val sequences = Collections.synchronizedList(mutableListOf<Long>())
        val wires = Collections.synchronizedList(mutableListOf<Long>())
        val transport = NativeQuicTransport({ event ->
            if (event.eventSeq == 1L) {
                entered.countDown()
                unblock.await(5, TimeUnit.SECONDS)
            }
            sequences.add(event.eventSeq)
            if (event is QuicTransportEvent.CursorRecord) wires.add(event.take().update.wireId)
            delivered.countDown()
        }, bindings, eventQueueCapacity = 1, eventByteBudget = 64)
        var nativeSequence = 1L
        fun position(wire: Int, positionSequence: Int): Long {
            val data = java.nio.ByteBuffer.allocate(32).putInt(9 shl 24).putInt(wire).putInt(0)
                .putInt(positionSequence).putInt(800).putInt(600).putInt(7).putInt(8).array()
            assertTrue(bindings.callback.onCursorRecord(data, ++nativeSequence))
            return nativeSequence
        }
        try {
            assertTrue(transport.start(validConfig()))
            assertTrue(bindings.callback.onStream0Data(0, ByteArray(32), false, false, nativeSequence))
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            for (i in 1..200) position(7, i)
            val control = ++nativeSequence
            assertTrue(bindings.callback.onStream0Data(32, ByteArray(32), false, false, control))
            val otherWire = position(8, 1)
            position(9, 1)
            for (i in 201..400) position(7, i)
            val latest = nativeSequence
            position(7, 399)
            unblock.countDown()
            assertTrue(delivered.await(5, TimeUnit.SECONDS))
            assertEquals(listOf(1L, control, otherWire, latest), sequences)
            assertEquals(listOf(8L, 7L), wires)
            assertEquals(0, bindings.closeCalls.get())
            // Even discarded positions consumed their native event sequence.
            assertTrue(bindings.callback.onStream0Data(64, byteArrayOf(1), false, false, ++nativeSequence))
        } finally {
            unblock.countDown()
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
        val terminalDelivered = CountDownLatch(1)
        val firstEvent = AtomicReference<QuicTransportEvent.Stream0Data>()
        val terminal = AtomicReference<QuicTransportEvent.Closed>()
        val transport =
            NativeQuicTransport(
                {
                    if (it is QuicTransportEvent.Stream0Data) {
                        firstEvent.set(it)
                        firstStarted.countDown()
                        releaseFirst.await(5, TimeUnit.SECONDS)
                        firstReturned.countDown()
                    } else if (it is QuicTransportEvent.Closed) {
                        terminal.set(it)
                        terminalDelivered.countDown()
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

            val callbackResult = AtomicReference<Boolean>()
            val callbackThread =
                Thread {
                    callbackResult.set(
                        bindings.callback.onStream0Data(
                            64,
                            rejectedBytes,
                            false,
                            false,
                            2,
                        ),
                    )
                }
            callbackThread.start()
            assertArrayEquals(ByteArray(64), runningBytes)
            assertTrue(
                waitUntil {
                    callbackThread.state == Thread.State.BLOCKED
                },
            )
            releaseFirst.countDown()
            callbackThread.join(5_000)
            assertFalse(callbackThread.isAlive)
            assertFalse(callbackResult.get())
            assertTrue(terminalDelivered.await(5, TimeUnit.SECONDS))
            assertEquals(QuicNativeStatus.TRANSPORT_FAILURE, terminal.get().status)
            assertEquals(0x1004L, terminal.get().appCode)
            assertArrayEquals(ByteArray(1), rejectedBytes)
            assertTrue(bindings.releaseCompleted.await(5, TimeUnit.SECONDS))
            assertEquals(1, bindings.closeCalls.get())
            assertEquals(1, bindings.releaseCalls.get())
            assertEquals(0x1004L, bindings.lastCloseCode)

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

    /**
     * Verifies exact SESSION_READY H.264 values cross the testable native boundary only while the
     * connection generation is live.
     */
    @Test
    fun h264ReceiverConfigurationIsValidatedAndForwarded() {
        val bindings = FakeNativeQuicBindings()
        val transport = NativeQuicTransport({}, bindings)
        val config =
            MediaReceiveGenerationConfig(
                H264VideoReceiveConfig(
                    sessionWireId = 0xffff_ffffL,
                    mediaEpoch = 1,
                    completeDatagram = 552,
                    videoShard = 512,
                    codecConfigurationGeneration = 0xffff_ffffL,
                    maximumVideoAccessUnitBytes = VideoReceiveLimits.DEFAULT_ACCESS_UNIT_BYTES,
                ),
                audio = null,
            )
        try {
            assertFalse(transport.installInitialMediaReceiveGeneration(config))
            assertTrue(transport.start(validConfig()))
            assertFalse(transport.installInitialMediaReceiveGeneration(config))
            assertTrue(transport.promote())
            assertTrue(transport.installInitialMediaReceiveGeneration(config))
            assertEquals(config.video, bindings.lastVideoConfig)
        } finally {
            transport.close()
        }
        assertFalse(transport.installInitialMediaReceiveGeneration(config))
    }

    /**
     * Verifies one prepared slot can be promoted or cancelled only by its exact successor wire ID.
     */
    @Test
    fun mediaReceiveGenerationTransitionsAreExactAndBounded() {
        val bindings = FakeNativeQuicBindings()
        val transport = NativeQuicTransport({}, bindings)
        val initial = mediaConfig(sessionWireId = 1)
        val successor = mediaConfig(sessionWireId = 2, audioEnabled = true)
        val nextSuccessor = mediaConfig(sessionWireId = 3)
        try {
            assertTrue(transport.start(validConfig()))
            assertTrue(transport.promote())
            assertFalse(transport.prepareMediaReceiveGeneration(successor))
            assertTrue(transport.installInitialMediaReceiveGeneration(initial))

            assertFalse(transport.prepareMediaReceiveGeneration(initial))
            assertTrue(transport.prepareMediaReceiveGeneration(successor))
            assertEquals(successor, bindings.lastPreparedMediaConfig)
            assertFalse(transport.prepareMediaReceiveGeneration(nextSuccessor))
            assertFalse(transport.promotePreparedMediaReceiveGeneration(3))
            assertFalse(transport.cancelPreparedMediaReceiveGeneration(3))

            assertTrue(transport.promotePreparedMediaReceiveGeneration(2))
            assertEquals(2L, bindings.lastPromotedMediaWireId)
            assertFalse(transport.promotePreparedMediaReceiveGeneration(2))
            assertFalse(transport.resetActiveMediaReceiveGeneration(1))
            assertTrue(transport.resetActiveMediaReceiveGeneration(2))

            assertTrue(transport.prepareMediaReceiveGeneration(nextSuccessor))
            assertTrue(transport.cancelPreparedMediaReceiveGeneration(3))
            assertEquals(3L, bindings.lastCancelledMediaWireId)
            assertFalse(transport.cancelPreparedMediaReceiveGeneration(3))
        } finally {
            transport.close()
        }
    }

    /** Verifies an atomic media generation cannot combine different Audio and Video selections. */
    @Test
    fun mediaReceiveGenerationRequiresOneWireIdentityAndDatagramLimit() {
        val video = mediaConfig(sessionWireId = 1).video
        try {
            MediaReceiveGenerationConfig(video, OpusAudioReceiveConfig(2, 552))
            fail("different Audio session should be rejected")
        } catch (_: IllegalArgumentException) {
            // Expected before any partial generation can reach JNI.
        }
        try {
            MediaReceiveGenerationConfig(video, OpusAudioReceiveConfig(1, 1200))
            fail("different Audio DATAGRAM selection should be rejected")
        } catch (_: IllegalArgumentException) {
            // Expected before any partial generation can reach JNI.
        }
    }

    /**
     * Verifies standalone H.264 receive configuration rejects every packet-fit boundary error.
     */
    @Test
    fun h264ReceiverConfigurationRejectsInvalidLimits() {
        fun rejects(create: () -> Unit): Boolean =
            try {
                create()
                false
            } catch (_: IllegalArgumentException) {
                true
            }

        assertTrue(
            rejects {
                H264VideoReceiveConfig(
                    0,
                    1,
                    552,
                    512,
                    1,
                    VideoReceiveLimits.DEFAULT_ACCESS_UNIT_BYTES,
                )
            },
        )
        assertTrue(
            rejects {
                H264VideoReceiveConfig(
                    1,
                    0,
                    552,
                    512,
                    1,
                    VideoReceiveLimits.DEFAULT_ACCESS_UNIT_BYTES,
                )
            },
        )
        assertTrue(
            rejects {
                H264VideoReceiveConfig(
                    1,
                    1,
                    551,
                    512,
                    1,
                    VideoReceiveLimits.DEFAULT_ACCESS_UNIT_BYTES,
                )
            },
        )
        assertTrue(
            rejects {
                H264VideoReceiveConfig(
                    1,
                    1,
                    552,
                    513,
                    1,
                    VideoReceiveLimits.DEFAULT_ACCESS_UNIT_BYTES,
                )
            },
        )
        assertTrue(
            rejects {
                H264VideoReceiveConfig(
                    1,
                    1,
                    552,
                    528,
                    1,
                    VideoReceiveLimits.DEFAULT_ACCESS_UNIT_BYTES,
                )
            },
        )
        assertTrue(
            rejects {
                H264VideoReceiveConfig(
                    1,
                    1,
                    552,
                    512,
                    0,
                    VideoReceiveLimits.DEFAULT_ACCESS_UNIT_BYTES,
                )
            },
        )
        assertTrue(
            rejects {
                H264VideoReceiveConfig(
                    1,
                    1,
                    552,
                    512,
                    1,
                    VideoReceiveLimits.MINIMUM_ACCESS_UNIT_BYTES - 1,
                )
            },
        )
        assertTrue(
            rejects {
                H264VideoReceiveConfig(
                    1,
                    1,
                    552,
                    512,
                    1,
                    VideoReceiveLimits.MAXIMUM_ACCESS_UNIT_BYTES + 1,
                )
            },
        )
    }

    /**
     * Verifies fixed Opus values cross the native boundary only after promotion and that reset
     * retains the exact configured receiver binding.
     */
    @Test
    fun opusAudioReceiverConfigurationAndResetAreBounded() {
        val bindings = FakeNativeQuicBindings()
        val transport = NativeQuicTransport({}, bindings)
        val audio = OpusAudioReceiveConfig(0xffff_ffffL, 1200)
        val config =
            MediaReceiveGenerationConfig(
                H264VideoReceiveConfig(
                    sessionWireId = 0xffff_ffffL,
                    mediaEpoch = 1,
                    completeDatagram = 1200,
                    videoShard = 1152,
                    codecConfigurationGeneration = 1,
                    maximumVideoAccessUnitBytes = VideoReceiveLimits.DEFAULT_ACCESS_UNIT_BYTES,
                ),
                audio,
            )
        try {
            assertFalse(transport.installInitialMediaReceiveGeneration(config))
            assertFalse(transport.resetActiveMediaReceiveGeneration(config.sessionWireId))
            assertTrue(transport.start(validConfig()))
            assertFalse(transport.installInitialMediaReceiveGeneration(config))
            assertTrue(transport.promote())
            assertTrue(transport.installInitialMediaReceiveGeneration(config))
            assertEquals(audio, bindings.lastAudioConfig)
            assertEquals(1150, audio.maximumPacketBytes)
            assertFalse(transport.installInitialMediaReceiveGeneration(config))
            assertTrue(transport.resetActiveMediaReceiveGeneration(config.sessionWireId))
            assertEquals(1, bindings.audioResetCalls)
        } finally {
            transport.close()
        }
        assertFalse(transport.resetActiveMediaReceiveGeneration(config.sessionWireId))
    }

    /** Verifies the aligned Audio coding-capacity and Opus packet ceilings. */
    @Test
    fun opusAudioReceiverConfigurationRejectsInvalidLimits() {
        fun rejects(create: () -> Unit): Boolean =
            try {
                create()
                false
            } catch (_: IllegalArgumentException) {
                true
            }

        assertTrue(rejects { OpusAudioReceiveConfig(0, 1200) })
        assertTrue(rejects { OpusAudioReceiveConfig(1, 551) })
        assertTrue(rejects { OpusAudioReceiveConfig(1, 65_536) })
        assertEquals(510, OpusAudioReceiveConfig(1, 552).maximumPacketBytes)
        assertEquals(1150, OpusAudioReceiveConfig(1, 1188).maximumPacketBytes)
    }

    /**
     * Verifies direct input configuration is post-promotion, retryable after native rejection,
     * exact-once after acceptance, and validates the complete unsigned session range.
     */
    @Test
    fun directInputConfigurationIsValidatedAndForwarded() {
        val bindings = FakeNativeQuicBindings()
        val transport = NativeQuicTransport({}, bindings)
        val config = DirectInputSendConfig(0xffff_ffffL, true)
        try {
            assertFalse(transport.configureDirectInputSender(config))
            assertTrue(transport.start(validConfig()))
            assertFalse(transport.configureDirectInputSender(config))
            assertTrue(transport.promote())

            bindings.directInputConfigureAccepted = false
            assertFalse(transport.configureDirectInputSender(config))
            bindings.directInputConfigureAccepted = true
            assertTrue(transport.configureDirectInputSender(config))
            assertEquals(config, bindings.lastDirectInputConfig)
            assertFalse(transport.configureDirectInputSender(config))
        } finally {
            transport.close()
        }
        assertFalse(transport.configureDirectInputSender(config))

        for (sessionWireId in listOf(0L, 0x1_0000_0000L)) {
            try {
                DirectInputSendConfig(sessionWireId, true)
                fail("invalid direct input session should be rejected")
            } catch (_: IllegalArgumentException) {
                // Expected before any native state can be installed.
            }
        }
    }

    /**
     * Verifies synchronous replacement preserves the predecessor on rejection and publishes the
     * successor only when native reports that no Reliable Input Lane needed retirement.
     */
    @Test
    fun directInputSynchronousReplacementIsAtomic() {
        val bindings = FakeNativeQuicBindings()
        val transport = NativeQuicTransport({}, bindings)
        val reliable = patternedBytes(72, 1)
        try {
            assertTrue(transport.start(validConfig()))
            assertTrue(transport.promote())
            assertTrue(transport.configureDirectInputSender(DirectInputSendConfig(7, true)))

            bindings.directInputReplacementResult = 0
            assertEquals(
                DirectInputSenderTransition.REJECTED,
                transport.replaceDirectInputSender(7, DirectInputSendConfig(8, true)),
            )
            assertEquals(7L, bindings.lastDirectInputPredecessorSessionWireId)
            assertTrue(transport.sendDirectInputReliable(reliable))

            bindings.directInputReplacementResult = 1
            assertEquals(
                DirectInputSenderTransition.READY,
                transport.replaceDirectInputSender(7, DirectInputSendConfig(8, true)),
            )
            assertTrue(transport.sendDirectInputReliable(reliable))
            assertEquals(
                DirectInputSenderTransition.REJECTED,
                transport.replaceDirectInputSender(7, DirectInputSendConfig(9, true)),
            )
            assertEquals(2, bindings.directInputReplacementCalls)
        } finally {
            transport.close()
        }
    }

    /**
     * Verifies an opened predecessor fences all input until the exact native retirement callback
     * publishes its successor generation.
     */
    @Test
    fun directInputAsynchronousReplacementFencesUntilReady() {
        val bindings = FakeNativeQuicBindings()
        val ready = AtomicReference<QuicTransportEvent.DirectInputSenderReady>()
        val delivered = CountDownLatch(1)
        val transport =
            NativeQuicTransport(
                {
                    if (it is QuicTransportEvent.DirectInputSenderReady) {
                        ready.set(it)
                        delivered.countDown()
                    }
                },
                bindings,
            )
        val reliable = patternedBytes(72, 1)
        val move = patternedBytes(40, 11)
        try {
            assertTrue(transport.start(validConfig()))
            assertTrue(transport.promote())
            assertTrue(transport.configureDirectInputSender(DirectInputSendConfig(7, true)))
            bindings.directInputReplacementResult = 2

            assertEquals(
                DirectInputSenderTransition.RETIRING,
                transport.replaceDirectInputSender(7, DirectInputSendConfig(8, true)),
            )
            assertFalse(transport.sendDirectInputReliable(reliable))
            assertFalse(transport.sendDirectInputDatagram(move))
            assertTrue(bindings.callback.onDirectInputSenderReady(8, 1))
            assertTrue(delivered.await(5, TimeUnit.SECONDS))
            assertEquals(8L, ready.get().sessionWireId)
            assertEquals(1L, ready.get().eventSeq)
            assertTrue(transport.sendDirectInputReliable(reliable))
            assertTrue(transport.sendDirectInputDatagram(move))
        } finally {
            transport.close()
        }
    }

    /**
     * Verifies a native retirement callback can complete on another thread while the initiating
     * JNI call still owns the transport's public-call lock.
     */
    @Test
    fun directInputRetirementCallbackDoesNotWaitForNativeCall() {
        val bindings = FakeNativeQuicBindings()
        val callbackReturned = CountDownLatch(1)
        val delivered = CountDownLatch(1)
        val transport =
            NativeQuicTransport(
                {
                    if (it is QuicTransportEvent.DirectInputSenderReady) {
                        delivered.countDown()
                    }
                },
                bindings,
            )
        try {
            assertTrue(transport.start(validConfig()))
            assertTrue(transport.promote())
            assertTrue(transport.configureDirectInputSender(DirectInputSendConfig(7, true)))
            bindings.directInputReplacementResult = 2
            bindings.directInputReplacementAction = {
                val callbackThread =
                    Thread {
                        assertTrue(bindings.callback.onDirectInputSenderReady(8, 1))
                        callbackReturned.countDown()
                    }
                callbackThread.start()
                assertTrue(
                    "retirement callback must not wait for the initiating native call",
                    callbackReturned.await(2, TimeUnit.SECONDS),
                )
                callbackThread.join(5_000)
                assertFalse(callbackThread.isAlive)
            }

            assertEquals(
                DirectInputSenderTransition.RETIRING,
                transport.replaceDirectInputSender(7, DirectInputSendConfig(8, true)),
            )
            assertTrue(delivered.await(5, TimeUnit.SECONDS))
            assertTrue(transport.sendDirectInputReliable(patternedBytes(72, 1)))
        } finally {
            transport.close()
        }
    }

    /** Verifies a stale or mismatched native lane transition fails the transport closed. */
    @Test
    fun directInputReplacementRejectsMismatchedReadyCallback() {
        val bindings = FakeNativeQuicBindings()
        val terminal = AtomicReference<QuicTransportEvent.Closed>()
        val transport =
            NativeQuicTransport(
                {
                    if (it is QuicTransportEvent.Closed) {
                        terminal.set(it)
                    }
                },
                bindings,
            )
        try {
            assertTrue(transport.start(validConfig()))
            assertTrue(transport.promote())
            assertTrue(transport.configureDirectInputSender(DirectInputSendConfig(7, true)))
            bindings.directInputReplacementResult = 2
            assertEquals(
                DirectInputSenderTransition.RETIRING,
                transport.replaceDirectInputSender(7, DirectInputSendConfig(8, true)),
            )

            assertFalse(bindings.callback.onDirectInputSenderReady(9, 1))
            assertEquals(QuicNativeStatus.PROTOCOL_FAILURE, terminal.get().status)
            assertEquals(0x1001L, terminal.get().appCode)
            assertEquals(1, bindings.closeCalls.get())
            assertEquals(1, bindings.releaseCalls.get())
        } finally {
            transport.close()
        }
    }

    /**
     * Verifies exact reliable input records are copied for native ownership, cleared after each
     * synchronous call, and rejected at every adjacent size boundary.
     */
    @Test
    fun directInputSendsRequireExactCanonicalSizesAndClearCopies() {
        val bindings = FakeNativeQuicBindings()
        val transport = NativeQuicTransport({}, bindings)
        val reliable = patternedBytes(58, 1)
        val move = patternedBytes(40, 11)
        try {
            assertFalse(transport.sendDirectInputReliable(reliable))
            assertFalse(transport.sendDirectInputDatagram(move))
            assertTrue(transport.start(validConfig()))
            assertTrue(transport.promote())
            assertTrue(transport.configureDirectInputSender(DirectInputSendConfig(7, true)))

            for (size in listOf(58, 60, 62, 72)) {
                val frame = patternedBytes(size, size)
                assertTrue(transport.sendDirectInputReliable(frame))
                assertArrayEquals(ByteArray(size), bindings.lastReliableInputReference)
                assertArrayEquals(patternedBytes(size, size), frame)
            }
            val pointerMove = patternedBytes(28, 7)
            assertTrue(transport.sendDirectInputDatagram(pointerMove))
            assertArrayEquals(ByteArray(28), bindings.lastInputDatagramReference)
            assertArrayEquals(patternedBytes(28, 7), pointerMove)
            assertTrue(transport.sendDirectInputDatagram(move))
            assertArrayEquals(ByteArray(40), bindings.lastInputDatagramReference)
            assertArrayEquals(patternedBytes(40, 11), move)

            for (invalidSize in listOf(57, 59, 61, 63, 71, 73)) {
                try {
                    transport.sendDirectInputReliable(ByteArray(invalidSize))
                    fail("noncanonical reliable-input size should be rejected")
                } catch (_: IllegalArgumentException) {
                    // Expected before copying or entering native code.
                }
            }
            for (invalidSize in listOf(27, 29, 39, 41)) {
                try {
                    transport.sendDirectInputDatagram(ByteArray(invalidSize))
                    fail("noncanonical input DATAGRAM size should be rejected")
                } catch (_: IllegalArgumentException) {
                    // Expected before copying or entering native code.
                }
            }
        } finally {
            transport.close()
        }
    }

    /** Verifies configuration cannot split the protocol's atomic direct-touch capability pair. */
    @Test
    fun directInputConfigurationRequiresRealtimePair() {
        try {
            DirectInputSendConfig(9, false)
            fail("reliable-only direct touch should be rejected")
        } catch (_: IllegalArgumentException) {
            // Expected before a partial input sender can reach native transport.
        }
    }

    /**
     * Verifies decoded PCM transfers once into the shared event sequence and malformed Audio
     * metadata clears the JNI array before fail-close.
     */
    @Test
    fun opusAudioPcmCallbackOwnsClearsAndValidatesSamples() {
        val bindings = FakeNativeQuicBindings()
        val delivered = CountDownLatch(1)
        val copied = AtomicReference<ShortArray>()
        val retained = AtomicReference<QuicTransportEvent.AudioPcmBlock>()
        val transport =
            NativeQuicTransport(
                {
                    if (it is QuicTransportEvent.AudioPcmBlock) {
                        retained.set(it)
                        copied.set(it.copyInterleavedPcm())
                        delivered.countDown()
                    }
                },
                bindings,
            )
        val pcm = ShortArray(OpusAudioReceiveLimits.PCM_VALUES_PER_BLOCK) { it.toShort() }
        try {
            assertTrue(transport.start(validConfig()))
            assertTrue(transport.promote())
            assertTrue(
                transport.installInitialMediaReceiveGeneration(
                    MediaReceiveGenerationConfig(
                        H264VideoReceiveConfig(
                            sessionWireId = 1,
                            mediaEpoch = 1,
                            completeDatagram = 1200,
                            videoShard = 1152,
                            codecConfigurationGeneration = 1,
                            maximumVideoAccessUnitBytes =
                                VideoReceiveLimits.DEFAULT_ACCESS_UNIT_BYTES,
                        ),
                        OpusAudioReceiveConfig(1, 1200),
                    ),
                ),
            )
            assertTrue(bindings.callback.onAudioPcmBlock(pcm, 1, 960, 2, 1, 1))
            assertTrue(delivered.await(5, TimeUnit.SECONDS))
            assertArrayEquals(
                ShortArray(OpusAudioReceiveLimits.PCM_VALUES_PER_BLOCK) { it.toShort() },
                copied.get(),
            )
            assertEquals(960L, retained.get().firstPcmSampleIndex)
            assertEquals(1L, retained.get().sessionWireId)
            assertEquals(2, retained.get().recoveredPacketCount)
            assertEquals(1, retained.get().concealedPacketCount)
            assertTrue(waitUntil { retained.get().copyInterleavedPcm().all { it == 0.toShort() } })
            assertTrue(waitUntil { pcm.all { it == 0.toShort() } })

            val malformed = ShortArray(OpusAudioReceiveLimits.PCM_VALUES_PER_BLOCK) { 7 }
            assertFalse(bindings.callback.onAudioPcmBlock(malformed, 1, 1920, 3, 2, 2))
            assertArrayEquals(ShortArray(malformed.size), malformed)
            assertEquals(1, bindings.closeCalls.get())
            assertEquals(1, bindings.releaseCalls.get())
            assertEquals(0x1001L, bindings.lastCloseCode)
        } finally {
            transport.close()
        }
    }

    /**
     * Verifies stable native recovery reasons are serialized and an undefined reason produces the
     * sole protocol terminal event.
     */
    @Test
    fun videoRecoveryReasonsAreMappedAndUndefinedValueFailsClosed() {
        val bindings = FakeNativeQuicBindings()
        val recoveries = Collections.synchronizedList(mutableListOf<QuicVideoRecoveryReason>())
        val recoveryDelivered = CountDownLatch(4)
        val terminal = AtomicReference<QuicTransportEvent.Closed>()
        val terminalDelivered = CountDownLatch(1)
        val transport =
            NativeQuicTransport(
                {
                    when (it) {
                        is QuicTransportEvent.VideoRecoveryRequired -> {
                            recoveries.add(it.reason)
                            recoveryDelivered.countDown()
                        }

                        is QuicTransportEvent.Closed -> {
                            terminal.set(it)
                            terminalDelivered.countDown()
                        }

                        else -> {
                            Unit
                        }
                    }
                },
                bindings,
            )
        try {
            configureVideoTransport(transport)
            assertTrue(bindings.callback.onVideoRecoveryRequired(1, 1, 1))
            assertTrue(bindings.callback.onVideoRecoveryRequired(1, 2, 2))
            assertTrue(bindings.callback.onVideoRecoveryRequired(1, 3, 3))
            assertTrue(bindings.callback.onVideoRecoveryRequired(1, 4, 4))
            assertTrue(recoveryDelivered.await(5, TimeUnit.SECONDS))
            assertEquals(
                listOf(
                    QuicVideoRecoveryReason.REASSEMBLY_WINDOW_EXHAUSTED,
                    QuicVideoRecoveryReason.CONFLICTING_SHARD,
                    QuicVideoRecoveryReason.INVALID_ACCESS_UNIT,
                    QuicVideoRecoveryReason.KEY_FRAME_MISSING,
                ),
                recoveries,
            )

            assertFalse(bindings.callback.onVideoRecoveryRequired(1, 5, 5))
            assertTrue(terminalDelivered.await(5, TimeUnit.SECONDS))
            assertEquals(5L, terminal.get().eventSeq)
            assertEquals(QuicNativeStatus.PROTOCOL_FAILURE, terminal.get().status)
            assertEquals(0x1001L, terminal.get().appCode)
            assertEquals(1, bindings.closeCalls.get())
            assertEquals(1, bindings.releaseCalls.get())
        } finally {
            transport.close()
        }
    }

    /**
     * Verifies one complete native access unit is copied, ordered, delivered once, and overwritten
     * on both sides of the callback boundary.
     */
    @Test
    fun videoAccessUnitCallbackOwnsAndClearsBytes() {
        val bindings = FakeNativeQuicBindings()
        val delivered = CountDownLatch(1)
        val copied = AtomicReference<ByteArray>()
        val retainedEvent = AtomicReference<QuicTransportEvent.VideoAccessUnit>()
        val transport =
            NativeQuicTransport(
                {
                    if (it is QuicTransportEvent.VideoAccessUnit) {
                        retainedEvent.set(it)
                        copied.set(it.copyAccessUnit())
                        delivered.countDown()
                    }
                },
                bindings,
            )
        val accessUnit = byteArrayOf(0, 0, 0, 1, 0x67, 0x01)
        try {
            configureVideoTransport(transport)
            assertTrue(
                bindings.callback.onVideoAccessUnit(
                    accessUnit,
                    1,
                    true,
                    0x7fff_ffff,
                    0xffff_ffffL,
                    1,
                ),
            )
            assertTrue(delivered.await(5, TimeUnit.SECONDS))
            assertArrayEquals(byteArrayOf(0, 0, 0, 1, 0x67, 0x01), copied.get())
            assertEquals(0x7fff_ffffL, retainedEvent.get().frameId)
            assertEquals(1L, retainedEvent.get().sessionWireId)
            assertEquals(0xffff_ffffL, retainedEvent.get().codecConfigurationGeneration)
            assertTrue(retainedEvent.get().keyFrame)
            assertTrue(waitUntilCleared { retainedEvent.get().copyAccessUnit() })
            assertTrue(waitUntilCleared { accessUnit })
        } finally {
            transport.close()
        }
    }

    /**
     * Verifies malformed native access-unit metadata fails closed as a protocol violation and
     * clears the transferred JNI bytes before returning.
     */
    @Test
    fun malformedVideoAccessUnitCallbackFailsClosed() {
        val bindings = FakeNativeQuicBindings()
        val transport = NativeQuicTransport({}, bindings)
        val accessUnit = byteArrayOf(0, 0, 1, 0x65)
        try {
            configureVideoTransport(transport)
            assertFalse(
                bindings.callback.onVideoAccessUnit(
                    accessUnit,
                    1,
                    false,
                    0,
                    1,
                    1,
                ),
            )
            assertArrayEquals(ByteArray(accessUnit.size), accessUnit)
            assertEquals(1, bindings.closeCalls.get())
            assertEquals(1, bindings.releaseCalls.get())
            assertEquals(0x1001L, bindings.lastCloseCode)
        } finally {
            transport.close()
        }
    }

    /**
     * Verifies complete access units participate in the existing aggregate callback byte budget.
     */
    @Test
    fun videoAccessUnitCallbackUsesAggregateByteBudget() {
        val bindings = FakeNativeQuicBindings()
        val callbackStarted = CountDownLatch(1)
        val releaseCallback = CountDownLatch(1)
        val terminalDelivered = CountDownLatch(1)
        val terminal = AtomicReference<QuicTransportEvent.Closed>()
        val transport =
            NativeQuicTransport(
                {
                    if (it is QuicTransportEvent.Closed) {
                        terminal.set(it)
                        terminalDelivered.countDown()
                    } else {
                        callbackStarted.countDown()
                        releaseCallback.await(5, TimeUnit.SECONDS)
                    }
                },
                bindings,
                eventByteBudget = 64,
            )
        val control = ByteArray(VideoReceiveLimits.CONTROL_CALLBACK_HEADROOM_BYTES) { 1 }
        val accessUnit = ByteArray(VideoReceiveLimits.MINIMUM_ACCESS_UNIT_BYTES) { 7 }
        val overflow = byteArrayOf(9)
        try {
            configureVideoTransport(
                transport,
                VideoReceiveLimits.MINIMUM_ACCESS_UNIT_BYTES,
            )
            assertTrue(bindings.callback.onStream0Data(0, control, false, false, 1))
            assertTrue(callbackStarted.await(5, TimeUnit.SECONDS))
            assertTrue(
                bindings.callback.onVideoAccessUnit(
                    accessUnit.clone(),
                    1,
                    true,
                    1,
                    1,
                    2,
                ),
            )
            assertTrue(
                bindings.callback.onVideoAccessUnit(
                    accessUnit.clone(),
                    1,
                    false,
                    2,
                    1,
                    3,
                ),
            )
            val overflowResult = AtomicReference<Boolean>()
            val overflowThread =
                Thread {
                    overflowResult.set(
                        bindings.callback.onStream0Data(
                            1,
                            overflow,
                            false,
                            false,
                            4,
                        ),
                    )
                }
            overflowThread.start()
            assertTrue(
                waitUntil {
                    overflowThread.state == Thread.State.BLOCKED
                },
            )
            releaseCallback.countDown()
            overflowThread.join(5_000)
            assertFalse(overflowThread.isAlive)
            assertFalse(overflowResult.get())
            assertTrue(terminalDelivered.await(5, TimeUnit.SECONDS))
            assertEquals(QuicNativeStatus.TRANSPORT_FAILURE, terminal.get().status)
            assertEquals(0x1004L, terminal.get().appCode)
            assertArrayEquals(ByteArray(control.size), control)
            assertArrayEquals(ByteArray(overflow.size), overflow)
            assertEquals(1, bindings.closeCalls.get())
            assertEquals(1, bindings.releaseCalls.get())
            assertEquals(0x1004L, bindings.lastCloseCode)
        } finally {
            releaseCallback.countDown()
            transport.close()
        }
    }

    /**
     * Verifies the production dispatcher budget can retain two negotiated-maximum Video access
     * units while one maximum Control callback is still executing.
     */
    @Test
    fun defaultCallbackBudgetAccommodatesTwoMaximumVideosAlongsideControl() {
        val bindings = FakeNativeQuicBindings()
        val controlStarted = CountDownLatch(1)
        val releaseControl = CountDownLatch(1)
        val videoDelivered = CountDownLatch(2)
        val transport =
            NativeQuicTransport(
                {
                    when (it) {
                        is QuicTransportEvent.Stream0Data -> {
                            controlStarted.countDown()
                            releaseControl.await(5, TimeUnit.SECONDS)
                        }

                        is QuicTransportEvent.VideoAccessUnit -> {
                            videoDelivered.countDown()
                        }

                        else -> {
                            Unit
                        }
                    }
                },
                bindings,
            )
        val control = ByteArray(64 * 1024) { 1 }
        val maximumVideo1 =
            ByteArray(VideoReceiveLimits.DEFAULT_ACCESS_UNIT_BYTES) { 2 }
        val maximumVideo2 =
            ByteArray(VideoReceiveLimits.DEFAULT_ACCESS_UNIT_BYTES) { 3 }
        try {
            configureVideoTransport(transport)
            assertTrue(bindings.callback.onStream0Data(0, control, false, false, 1))
            assertTrue(controlStarted.await(5, TimeUnit.SECONDS))
            assertTrue(
                bindings.callback.onVideoAccessUnit(
                    maximumVideo1,
                    1,
                    true,
                    1,
                    1,
                    2,
                ),
            )
            assertTrue(
                bindings.callback.onVideoAccessUnit(
                    maximumVideo2,
                    1,
                    false,
                    2,
                    1,
                    3,
                ),
            )
            assertArrayEquals(ByteArray(control.size), control)

            releaseControl.countDown()
            assertTrue(videoDelivered.await(5, TimeUnit.SECONDS))
            assertTrue(waitUntilCleared { maximumVideo1 })
            assertTrue(waitUntilCleared { maximumVideo2 })
            assertEquals(0, bindings.closeCalls.get())
        } finally {
            releaseControl.countDown()
            transport.close()
        }
    }

    /**
     * Promote and configure one test transport for native Video callback delivery.
     */
    private fun configureVideoTransport(
        transport: NativeQuicTransport,
        maximumVideoAccessUnitBytes: Int = VideoReceiveLimits.DEFAULT_ACCESS_UNIT_BYTES,
    ) {
        assertTrue(transport.start(validConfig()))
        assertTrue(transport.promote())
        assertTrue(
            transport.installInitialMediaReceiveGeneration(
                MediaReceiveGenerationConfig(
                    H264VideoReceiveConfig(
                        sessionWireId = 1,
                        mediaEpoch = 1,
                        completeDatagram = 552,
                        videoShard = 512,
                        codecConfigurationGeneration = 1,
                        maximumVideoAccessUnitBytes = maximumVideoAccessUnitBytes,
                    ),
                    audio = null,
                ),
            ),
        )
    }

    /** Builds one exact test receive generation with optional fixed-profile Audio. */
    private fun mediaConfig(
        sessionWireId: Long,
        audioEnabled: Boolean = false,
    ): MediaReceiveGenerationConfig =
        MediaReceiveGenerationConfig(
            H264VideoReceiveConfig(
                sessionWireId = sessionWireId,
                mediaEpoch = 1,
                completeDatagram = 552,
                videoShard = 512,
                codecConfigurationGeneration = 1,
                maximumVideoAccessUnitBytes = VideoReceiveLimits.DEFAULT_ACCESS_UNIT_BYTES,
            ),
            if (audioEnabled) OpusAudioReceiveConfig(sessionWireId, 552) else null,
        )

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
     * Waits for an asynchronous test condition without introducing a fixed delay.
     */
    private fun waitUntil(condition: () -> Boolean): Boolean {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (System.nanoTime() - deadline < 0) {
            if (condition()) {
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
        var lastTicketReference: ByteArray? = null
        var lastEarlyHelloReference: ByteArray? = null
        var lastDataReference: ByteArray? = null
        var lastFin = false
        var lastTag = 0L
        var lastVideoConfig: H264VideoReceiveConfig? = null
        var lastAudioConfig: OpusAudioReceiveConfig? = null
        var lastPreparedMediaConfig: MediaReceiveGenerationConfig? = null
        var lastPromotedMediaWireId = 0L
        var lastCancelledMediaWireId = 0L
        var audioResetCalls = 0
        var lastDirectInputConfig: DirectInputSendConfig? = null
        var lastDirectInputPredecessorSessionWireId = 0L
        var directInputReplacementResult = 0
        var directInputReplacementCalls = 0
        var directInputReplacementAction: (() -> Unit)? = null
        var lastReliableInputReference: ByteArray? = null
        var lastInputDatagramReference: ByteArray? = null
        var directInputConfigureAccepted = true
        var inputDatagramCalls = 0
        var lastCloseCode = -1L
        var closeFailure: Throwable? = null
        var closeAction: (() -> Unit)? = null
        var startAction: (() -> Unit)? = null
        val closeCalls = AtomicInteger()
        val startCalls = AtomicInteger()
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
            resumptionTicket: ByteArray?,
            earlyHello: ByteArray?,
        ): Boolean {
            assertEquals(0x12345678L, handle)
            lastHost = host
            lastPort = port
            lastProfile = profile
            lastPinReference = expectedHostSpkiSha256
            lastTicketReference = resumptionTicket
            lastEarlyHelloReference = earlyHello
            startCalls.incrementAndGet()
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

        override fun installInitialMediaReceiveGeneration(
            handle: Long,
            config: MediaReceiveGenerationConfig,
        ): Boolean {
            assertEquals(0x12345678L, handle)
            lastVideoConfig = config.video
            lastAudioConfig = config.audio
            return true
        }

        override fun prepareMediaReceiveGeneration(
            handle: Long,
            config: MediaReceiveGenerationConfig,
        ): Boolean {
            assertEquals(0x12345678L, handle)
            lastPreparedMediaConfig = config
            return true
        }

        override fun promotePreparedMediaReceiveGeneration(
            handle: Long,
            sessionWireId: Long,
        ): Boolean {
            assertEquals(0x12345678L, handle)
            lastPromotedMediaWireId = sessionWireId
            return true
        }

        override fun cancelPreparedMediaReceiveGeneration(
            handle: Long,
            sessionWireId: Long,
        ): Boolean {
            assertEquals(0x12345678L, handle)
            lastCancelledMediaWireId = sessionWireId
            return true
        }

        override fun resetActiveMediaReceiveGeneration(
            handle: Long,
            sessionWireId: Long,
        ): Boolean {
            assertEquals(0x12345678L, handle)
            ++audioResetCalls
            return true
        }

        override fun configureDirectInputSender(
            handle: Long,
            config: DirectInputSendConfig,
        ): Boolean {
            assertEquals(0x12345678L, handle)
            lastDirectInputConfig = config
            return directInputConfigureAccepted
        }

        override fun replaceDirectInputSender(
            handle: Long,
            predecessorSessionWireId: Long,
            config: DirectInputSendConfig,
        ): Int {
            assertEquals(0x12345678L, handle)
            lastDirectInputPredecessorSessionWireId = predecessorSessionWireId
            lastDirectInputConfig = config
            ++directInputReplacementCalls
            directInputReplacementAction?.invoke()
            return directInputReplacementResult
        }

        override fun sendDirectInputReliable(
            handle: Long,
            frame: ByteArray,
        ): Boolean {
            assertEquals(0x12345678L, handle)
            lastReliableInputReference = frame
            return true
        }

        override fun sendDirectInputDatagram(
            handle: Long,
            datagram: ByteArray,
        ): Boolean {
            assertEquals(0x12345678L, handle)
            lastInputDatagramReference = datagram
            ++inputDatagramCalls
            return true
        }

        override fun sendDirectMicDatagram(
            handle: Long,
            datagram: ByteArray,
        ): Boolean {
            assertEquals(0x12345678L, handle)
            return true
        }

        override fun followCurrentRoute(handle: Long): Boolean {
            assertEquals(0x12345678L, handle)
            return false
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
