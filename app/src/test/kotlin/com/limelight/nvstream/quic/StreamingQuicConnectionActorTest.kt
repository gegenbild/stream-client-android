package com.limelight.nvstream.quic

import com.limelight.nvstream.quic.transport.QuicNativeStatus
import com.limelight.nvstream.quic.transport.QuicTransport
import com.limelight.nvstream.quic.transport.QuicTransportConfig
import com.limelight.nvstream.quic.transport.QuicTransportEvent
import com.limelight.nvstream.quic.transport.QuicTransportListener
import java.util.Arrays
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executor
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Exercises proof-first Streaming admission without loading JNI or Android Keystore.
 */
class StreamingQuicConnectionActorTest {
    /**
     * Verifies proof-first bytes, fragmented response handling, Host ID defense in depth, and
     * promotion only after both successful responses.
     */
    @Test
    fun canonicalProofAndHelloCompleteBeforePromotion() {
        val fixture = Fixture()
        try {
            assertTrue(fixture.actor.start())
            assertTrue(waitUntil { fixture.transport.started.get() })

            fixture.transport.emitHandshake(fixture.hostIdentity)
            assertTrue(waitUntil { fixture.proofs.pending.get() != null })
            assertArrayEquals(fixture.codec.admissionHash, fixture.proofs.lastAdmissionHash)
            fixture.proofs.succeed(byteArrayOf(9, 8, 7))

            assertTrue(waitUntil { fixture.transport.lastSend.get() != null })
            assertArrayEquals(fixture.codec.batch, fixture.transport.lastSend.get())
            assertEquals(0, fixture.transport.promoteCalls.get())
            fixture.transport.emitSendComplete()
            fixture.transport.emitData(0, ByteArray(41) { 1 })
            fixture.transport.emitData(41, ByteArray(81) { 2 })

            assertTrue(waitUntil { fixture.ready.get() != null })
            val ready = requireNotNull(fixture.ready.get())
            assertEquals(1, fixture.transport.promoteCalls.get())
            assertEquals(fixture.transport.generation, ready.generation)
            assertArrayEquals(fixture.hostId, ready.response.hostId)
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies a native callback containing the complete admission response and ordinary Control
     * bytes publishes READY before exposing the suffix at its absolute stream offset.
     */
    @Test
    fun coalescedAdmissionAndControlDataPublishReadyBeforeSuffix() {
        val fixture = Fixture()
        try {
            fixture.startThroughProof()
            val suffix = byteArrayOf(7, 6, 5, 4)
            val coalesced = ByteArray(122) { 3 } + suffix

            fixture.transport.emitData(0, coalesced)
            coalesced.fill(99)

            assertTrue(waitUntil { fixture.controlData.size == 1 })
            assertEquals(2, fixture.events.size)
            assertTrue(fixture.events[0] is StreamingConnectionEvent.Ready)
            assertTrue(fixture.events[1] is StreamingConnectionEvent.ControlData)
            val control = fixture.controlData.single()
            assertEquals(122L, control.offset)
            assertEquals(suffix.size, control.size)
            assertFalse(control.fin)
            assertArrayEquals(suffix, control.copyData())
            val callerCopy = control.copyData()
            callerCopy.fill(42)
            assertArrayEquals(suffix, control.copyData())
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies READY accepts later contiguous callbacks and publishes the final callback with FIN
     * while retaining absolute stream offsets.
     */
    @Test
    fun readyAcceptsLaterControlDataAndFin() {
        val fixture = Fixture()
        try {
            fixture.startThroughProof()
            fixture.transport.emitData(0, ByteArray(122))
            assertTrue(waitUntil { fixture.ready.get() != null })

            fixture.transport.emitData(122, byteArrayOf(1, 2, 3))
            fixture.transport.emitData(125, byteArrayOf(4, 5), fin = true)

            assertTrue(waitUntil { fixture.controlData.size == 2 })
            val first = fixture.controlData[0]
            val second = fixture.controlData[1]
            assertEquals(122L, first.offset)
            assertArrayEquals(byteArrayOf(1, 2, 3), first.copyData())
            assertFalse(first.fin)
            assertEquals(125L, second.offset)
            assertArrayEquals(byteArrayOf(4, 5), second.copyData())
            assertTrue(second.fin)
            assertEquals(
                listOf(
                    StreamingConnectionEvent.Ready::class.java,
                    StreamingConnectionEvent.ControlData::class.java,
                    StreamingConnectionEvent.ControlData::class.java,
                ),
                fixture.events.map { it.javaClass },
            )
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies FIN before the exact admission-response boundary fails closed without promotion.
     */
    @Test
    fun finBeforeCompleteAdmissionFailsClosed() {
        val fixture = Fixture()
        try {
            fixture.startThroughProof()
            fixture.transport.emitData(0, ByteArray(121), fin = true)

            assertTrue(waitUntil { fixture.failed.get() != null })
            assertEquals(
                StreamingConnectionFailure.PROTOCOL_FAILED,
                requireNotNull(fixture.failed.get()).reason,
            )
            assertEquals(0, fixture.transport.promoteCalls.get())
            assertTrue(fixture.controlData.isEmpty())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies READY rejects both overlap and gap offsets instead of silently reassembling them.
     */
    @Test
    fun readyRejectsControlOffsetOverlapOrGap() {
        for (offset in listOf(121L, 123L)) {
            val fixture = Fixture()
            try {
                fixture.startThroughProof()
                fixture.transport.emitData(0, ByteArray(122))
                assertTrue(waitUntil { fixture.ready.get() != null })

                fixture.transport.emitData(offset, byteArrayOf(9))

                assertTrue(waitUntil { fixture.failed.get() != null })
                assertEquals(
                    StreamingConnectionFailure.PROTOCOL_FAILED,
                    requireNotNull(fixture.failed.get()).reason,
                )
                assertTrue(fixture.controlData.isEmpty())
            } finally {
                fixture.close()
            }
        }
    }

    /**
     * Verifies a native pin inconsistency fails before any Keystore request or stream write.
     */
    @Test
    fun mismatchedHandshakePinFailsBeforeProof() {
        val fixture = Fixture()
        try {
            assertTrue(fixture.actor.start())
            assertTrue(waitUntil { fixture.transport.started.get() })
            fixture.transport.emitHandshake(ByteArray(32) { 99 })

            assertTrue(waitUntil { fixture.failed.get() != null })
            val failure = requireNotNull(fixture.failed.get())
            assertEquals(
                StreamingConnectionFailure.HANDSHAKE_FAILED,
                failure.reason,
            )
            assertNull(fixture.proofs.pending.get())
            assertNull(fixture.transport.lastSend.get())
            assertEquals(1, fixture.transport.closeCalls.get())
            assertEquals(0x1001L, fixture.transport.lastCloseCode.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies signing failure terminates admission without exposing a partial stream batch.
     */
    @Test
    fun proofFailureSendsNothingAndCloses() {
        val fixture = Fixture()
        try {
            assertTrue(fixture.actor.start())
            assertTrue(waitUntil { fixture.transport.started.get() })
            fixture.transport.emitHandshake(fixture.hostIdentity)
            assertTrue(waitUntil { fixture.proofs.pending.get() != null })
            fixture.proofs.fail(IllegalStateException("keystore failed"))

            assertTrue(waitUntil { fixture.failed.get() != null })
            val failure = requireNotNull(fixture.failed.get())
            assertEquals(
                StreamingConnectionFailure.CLIENT_PROOF_FAILED,
                failure.reason,
            )
            assertNull(fixture.transport.lastSend.get())
            assertEquals(0, fixture.transport.promoteCalls.get())
            assertEquals(0x1002L, fixture.transport.lastCloseCode.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies early data and non-contiguous reverse offsets fail closed before response decode.
     */
    @Test
    fun earlyOrNonContiguousResponseFailsClosed() {
        for (early in listOf(true, false)) {
            val fixture = Fixture()
            try {
                fixture.startThroughProof()
                fixture.transport.emitData(
                    if (early) 0 else 1,
                    byteArrayOf(1),
                    early = early,
                )
                assertTrue(waitUntil { fixture.failed.get() != null })
                val failure = requireNotNull(fixture.failed.get())
                assertEquals(
                    StreamingConnectionFailure.PROTOCOL_FAILED,
                    failure.reason,
                )
                assertEquals(0, fixture.transport.promoteCalls.get())
                assertEquals(0x1001L, fixture.transport.lastCloseCode.get())
            } finally {
                fixture.close()
            }
        }
    }

    /**
     * Verifies a canonical response for another Host cannot publish the connection.
     */
    @Test
    fun responseHostIdMismatchPreventsPromotion() {
        val fixture = Fixture(responseHostId = ByteArray(16) { 44 })
        try {
            fixture.startThroughProof()
            fixture.transport.emitData(0, ByteArray(122))

            assertTrue(waitUntil { fixture.failed.get() != null })
            val failure = requireNotNull(fixture.failed.get())
            assertEquals(
                StreamingConnectionFailure.PROTOCOL_FAILED,
                failure.reason,
            )
            assertEquals(0, fixture.transport.promoteCalls.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies a connection that cannot deliver any handshake or Closed callback is reclaimed by
     * the connection-wide watchdog before it can retain a native registry slot indefinitely.
     */
    @Test
    fun connectionTimeoutClosesSilentNativeTransport() {
        val fixture = Fixture(connectionTimeoutMillis = 40)
        try {
            assertTrue(fixture.actor.start())
            assertTrue(waitUntil { fixture.transport.started.get() })

            assertTrue(waitUntil(timeoutMillis = 2_000) { fixture.failed.get() != null })
            val failure = requireNotNull(fixture.failed.get())
            assertEquals(
                StreamingConnectionFailure.CONNECTION_TIMED_OUT,
                failure.reason,
            )
            assertNull(fixture.proofs.pending.get())
            assertEquals(0x1005L, fixture.transport.lastCloseCode.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies the two-second-class admission timer closes stalled proof work and cancels its
     * generation.
     */
    @Test
    fun admissionTimeoutCancelsProofGeneration() {
        val fixture = Fixture(timeoutMillis = 40)
        try {
            assertTrue(fixture.actor.start())
            assertTrue(waitUntil { fixture.transport.started.get() })
            fixture.transport.emitHandshake(fixture.hostIdentity)
            assertTrue(waitUntil { fixture.proofs.pending.get() != null })

            assertTrue(waitUntil(timeoutMillis = 2_000) { fixture.failed.get() != null })
            val failure = requireNotNull(fixture.failed.get())
            assertEquals(
                StreamingConnectionFailure.ADMISSION_TIMED_OUT,
                failure.reason,
            )
            assertTrue(fixture.proofs.cancelled.get())
            assertTrue(fixture.proofs.cancelGenerationCalls.get() > 0)
            assertEquals(0x1005L, fixture.transport.lastCloseCode.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies caller close is idempotent and cancels a pending proof without publishing failure.
     */
    @Test
    fun callerCloseCancelsPendingProofExactlyOnce() {
        val fixture = Fixture()
        try {
            assertTrue(fixture.actor.start())
            assertTrue(waitUntil { fixture.transport.started.get() })
            fixture.transport.emitHandshake(fixture.hostIdentity)
            assertTrue(waitUntil { fixture.proofs.pending.get() != null })

            fixture.actor.close()
            fixture.actor.close()
            assertTrue(waitUntil { fixture.transport.closeCalls.get() == 1 })
            assertTrue(fixture.proofs.cancelled.get())
            assertNull(fixture.ready.get())
            assertNull(fixture.failed.get())
            assertEquals(0x1000L, fixture.transport.lastCloseCode.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies the narrow runtime overload boundary uses RESOURCE_LIMIT exactly once and cannot be
     * replaced by a later ordinary caller close.
     */
    @Test
    fun resourceLimitCloseUsesFixedApplicationCodeExactlyOnce() {
        val fixture = Fixture()
        try {
            fixture.actor.closeForResourceLimit()
            assertTrue(waitUntil { fixture.transport.closeCalls.get() == 1 })

            fixture.actor.close()
            Thread.sleep(100)
            assertEquals(1, fixture.transport.closeCalls.get())
            assertEquals(0x1004L, fixture.transport.lastCloseCode.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies untrusted cancellation hooks cannot skip admission-secret clearing, native close,
     * or executor termination.
     */
    @Test
    fun cancellationFailuresCannotSkipSecretCleanupOrTransportClose() {
        val fixture = Fixture()
        fixture.proofs.cancellationFailure = IllegalStateException("request cancel failed")
        fixture.proofs.cancelGenerationFailure = IllegalStateException("generation cancel failed")
        try {
            assertTrue(fixture.actor.start())
            assertTrue(waitUntil { fixture.transport.started.get() })
            fixture.transport.emitHandshake(fixture.hostIdentity)
            assertTrue(waitUntil { fixture.proofs.pending.get() != null })

            fixture.actor.close()

            assertTrue(waitUntil { fixture.transport.closeCalls.get() == 1 })
            assertEquals(0x1000L, fixture.transport.lastCloseCode.get())
            assertTrue(
                fixture.codec.lastSoftwareVersionReference
                    .get()
                    .all { it == 0.toByte() },
            )
            assertTrue(
                runCatching {
                    requireNotNull(fixture.codec.lastRequest.get()).copyRequestBytes()
                }.exceptionOrNull() is IllegalStateException,
            )
            assertNull(fixture.ready.get())
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies repeated propagation of the same fatal failure cannot interrupt the remaining
     * secret cleanup or native close operations.
     */
    @Test
    fun repeatedFatalCancellationFailureStillCompletesTerminalCleanup() {
        val fixture = Fixture()
        val fatal = TestVirtualMachineError()
        fixture.proofs.cancellationFailure = fatal
        fixture.proofs.cancelGenerationFailure = fatal
        try {
            assertTrue(fixture.actor.start())
            assertTrue(waitUntil { fixture.transport.started.get() })
            fixture.transport.emitHandshake(fixture.hostIdentity)
            assertTrue(waitUntil { fixture.proofs.pending.get() != null })

            fixture.actor.close()

            assertTrue(waitUntil { fixture.transport.closeCalls.get() == 1 })
            assertTrue(waitUntil { fixture.actorFatalFailure.get() === fatal })
            assertTrue(
                fixture.codec.lastSoftwareVersionReference
                    .get()
                    .all { it == 0.toByte() },
            )
            assertTrue(
                runCatching {
                    requireNotNull(fixture.codec.lastRequest.get()).copyRequestBytes()
                }.exceptionOrNull() is IllegalStateException,
            )
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies caller close wins over a handshake already queued behind a blocked native start, so
     * obsolete exporter material never reaches the proof scheduler.
     */
    @Test
    fun callerCloseWinsOverQueuedHandshakeDuringStart() {
        val fixture = Fixture()
        val startEntered = java.util.concurrent.CountDownLatch(1)
        val allowStartReturn = java.util.concurrent.CountDownLatch(1)
        fixture.transport.startAction = {
            startEntered.countDown()
            allowStartReturn.await(5, TimeUnit.SECONDS)
        }
        try {
            assertTrue(fixture.actor.start())
            assertTrue(startEntered.await(5, TimeUnit.SECONDS))
            fixture.transport.emitHandshake(fixture.hostIdentity)
            fixture.actor.close()
            allowStartReturn.countDown()

            assertTrue(waitUntil { fixture.transport.closeCalls.get() == 1 })
            assertNull(fixture.proofs.pending.get())
            assertNull(fixture.ready.get())
            assertNull(fixture.failed.get())
            assertEquals(0x1000L, fixture.transport.lastCloseCode.get())
        } finally {
            allowStartReturn.countDown()
            fixture.close()
        }
    }

    /**
     * Verifies caller close during response decoding prevents promotion and Ready publication when
     * the actor resumes ahead of the queued close command.
     */
    @Test
    fun callerCloseDuringDecodePreventsReadyPublication() {
        val fixture = Fixture()
        val decodeEntered = java.util.concurrent.CountDownLatch(1)
        val allowDecodeReturn = java.util.concurrent.CountDownLatch(1)
        fixture.codec.decodeAction = {
            decodeEntered.countDown()
            allowDecodeReturn.await(5, TimeUnit.SECONDS)
        }
        try {
            fixture.startThroughProof()
            fixture.transport.emitData(0, ByteArray(122))
            assertTrue(decodeEntered.await(5, TimeUnit.SECONDS))
            fixture.actor.close()
            allowDecodeReturn.countDown()

            assertTrue(waitUntil { fixture.transport.closeCalls.get() == 1 })
            assertEquals(0, fixture.transport.promoteCalls.get())
            assertNull(fixture.ready.get())
            assertNull(fixture.failed.get())
        } finally {
            allowDecodeReturn.countDown()
            fixture.close()
        }
    }

    /**
     * Verifies a failure followed by caller close cannot claim the transport owner twice.
     */
    @Test
    fun callerCloseAfterFailureDoesNotCloseTransportTwice() {
        val fixture = Fixture()
        try {
            assertTrue(fixture.actor.start())
            assertTrue(waitUntil { fixture.transport.started.get() })
            fixture.transport.emitHandshake(ByteArray(32) { 99 })
            assertTrue(waitUntil { fixture.failed.get() != null })
            assertEquals(1, fixture.transport.closeCalls.get())

            fixture.actor.close()
            Thread.sleep(100)
            assertEquals(1, fixture.transport.closeCalls.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies queue-saturation fallback never clears actor-owned input while a codec is using it,
     * closes the transport once, and prevents a native start after the actor resumes.
     */
    @Test
    fun queueRejectionDoesNotRaceActorOwnedCleanup() {
        val fixture = Fixture(actorQueueCapacity = 1)
        val prepareEntered = java.util.concurrent.CountDownLatch(1)
        val allowPrepareReturn = java.util.concurrent.CountDownLatch(1)
        val observedVersion = AtomicReference<ByteArray?>()
        fixture.codec.prepareAction = { softwareVersion ->
            prepareEntered.countDown()
            allowPrepareReturn.await(5, TimeUnit.SECONDS)
            observedVersion.set(softwareVersion.clone())
        }
        try {
            assertTrue(fixture.actor.start())
            assertTrue(prepareEntered.await(5, TimeUnit.SECONDS))

            fixture.transport.emitHandshake(fixture.hostIdentity)
            fixture.transport.emitHandshake(fixture.hostIdentity)
            assertTrue(waitUntil { fixture.transport.closeCalls.get() == 1 })

            allowPrepareReturn.countDown()
            assertTrue(waitUntil { observedVersion.get() != null })
            assertArrayEquals("Artemis/test".toByteArray(), observedVersion.get())
            assertFalse(fixture.transport.started.get())
            assertNull(fixture.proofs.pending.get())
            assertNull(fixture.ready.get())
            assertNull(fixture.failed.get())
            assertEquals(1, fixture.transport.closeCalls.get())
        } finally {
            allowPrepareReturn.countDown()
            fixture.close()
        }
    }

    private class Fixture(
        responseHostId: ByteArray? = null,
        timeoutMillis: Long = 1_000,
        connectionTimeoutMillis: Long = 1_000,
        actorQueueCapacity: Int = 32,
    ) {
        val hostId = ByteArray(16) { (it + 1).toByte() }
        val hostIdentity = ByteArray(32) { (it + 33).toByte() }
        val binding =
            HostSecurityBinding(
                hostId,
                hostIdentity,
                ByteArray(16) { (it + 65).toByte() },
                "test-key",
                CredentialScheme.ECDSA_P256_SHA256,
                ByteArray(32) { (it + 97).toByte() },
                1,
                1,
                0x7f,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY,
                null,
            )
        val transport = FakeTransport()
        val proofs = FakeProofScheduler()
        val codec = FakeAdmissionCodec(responseHostId ?: hostId)
        val ready = AtomicReference<StreamingConnectionEvent.Ready?>()
        val failed = AtomicReference<StreamingConnectionEvent.Failed?>()
        val controlData = CopyOnWriteArrayList<StreamingConnectionEvent.ControlData>()
        val events = CopyOnWriteArrayList<StreamingConnectionEvent>()
        val actorFatalFailure = AtomicReference<Throwable?>()
        val scheduler = ScheduledThreadPoolExecutor(1)
        val actor =
            StreamingQuicConnectionActor(
                "host.example",
                47989,
                binding,
                0x3f,
                "Artemis/test".toByteArray(),
                proofs,
                {
                    events.add(it)
                    when (it) {
                        is StreamingConnectionEvent.Ready -> ready.set(it)
                        is StreamingConnectionEvent.ControlData -> controlData.add(it)
                        is StreamingConnectionEvent.Failed -> failed.set(it)
                    }
                },
                QuicTransportFactory {
                    transport.listener = it
                    transport
                },
                codec,
                actorQueueCapacity = actorQueueCapacity,
                connectionTimeoutMillis = connectionTimeoutMillis,
                admissionTimeoutMillis = timeoutMillis,
                threadFactory =
                    java.util.concurrent.ThreadFactory { runnable ->
                        Thread(runnable, "quic-streaming-actor-test").apply {
                            uncaughtExceptionHandler =
                                Thread.UncaughtExceptionHandler { _, failure ->
                                    actorFatalFailure.set(failure)
                                }
                        }
                    },
                scheduler = scheduler,
            )

        fun startThroughProof() {
            assertTrue(actor.start())
            assertTrue(waitUntil { transport.started.get() })
            transport.emitHandshake(hostIdentity)
            assertTrue(waitUntil { proofs.pending.get() != null })
            proofs.succeed(byteArrayOf(9, 8, 7))
            assertTrue(waitUntil { transport.lastSend.get() != null })
        }

        fun close() {
            actor.close()
            scheduler.shutdownNow()
            scheduler.awaitTermination(5, TimeUnit.SECONDS)
        }
    }

    private class FakeTransport : QuicTransport {
        override val generation: Long = 77
        lateinit var listener: QuicTransportListener
        val started = AtomicBoolean(false)
        val closeCalls = AtomicInteger()
        val promoteCalls = AtomicInteger()
        val lastSend = AtomicReference<ByteArray?>()
        val lastCloseCode = AtomicReference<Long?>()
        var startAction: (() -> Unit)? = null

        override fun start(config: QuicTransportConfig): Boolean {
            assertEquals("host.example", config.host)
            assertEquals(47989, config.port)
            started.set(true)
            startAction?.invoke()
            return true
        }

        override fun sendStream0(
            data: ByteArray,
            fin: Boolean,
            tag: Long,
        ): Boolean {
            assertFalse(fin)
            assertEquals(1L, tag)
            lastSend.set(data.clone())
            return true
        }

        override fun promote(): Boolean {
            promoteCalls.incrementAndGet()
            return true
        }

        override fun close(appCode: Long) {
            closeCalls.incrementAndGet()
            lastCloseCode.set(appCode)
        }

        override fun close() {
            close(0x1000)
        }

        fun emitHandshake(pin: ByteArray) {
            listener.onEvent(
                QuicTransportEvent.HandshakeComplete(
                    generation,
                    1,
                    ByteArray(32) { (it + 11).toByte() },
                    pin.clone(),
                ),
            )
        }

        fun emitSendComplete() {
            listener.onEvent(
                QuicTransportEvent.Stream0SendComplete(
                    generation,
                    2,
                    1,
                    QuicNativeStatus.SUCCESS,
                ),
            )
        }

        fun emitData(
            offset: Long,
            bytes: ByteArray,
            early: Boolean = false,
            fin: Boolean = false,
        ) {
            listener.onEvent(
                QuicTransportEvent.Stream0Data(
                    generation,
                    3 + offset,
                    offset,
                    bytes,
                    fin,
                    early,
                ),
            )
        }
    }

    private class FakeProofScheduler : StreamingProofScheduler {
        data class Pending(
            val generation: Long,
            val executor: Executor,
            val callback: ClientProofCallback,
        )

        val pending = AtomicReference<Pending?>()
        val cancelled = AtomicBoolean(false)
        val cancelGenerationCalls = AtomicInteger()
        var lastAdmissionHash = ByteArray(0)
        var cancellationFailure: Throwable? = null
        var cancelGenerationFailure: Throwable? = null

        override fun submit(
            generation: Long,
            binding: HostSecurityBinding,
            exporter: ByteArray,
            admissionHash: ByteArray,
            callbackExecutor: Executor,
            callback: ClientProofCallback,
        ): StreamingProofCancellation {
            assertEquals(32, exporter.size)
            lastAdmissionHash = admissionHash.clone()
            pending.set(Pending(generation, callbackExecutor, callback))
            return StreamingProofCancellation {
                cancellationFailure?.let { throw it }
                cancelled.compareAndSet(false, true)
            }
        }

        override fun cancelGeneration(generation: Long): Int {
            cancelGenerationCalls.incrementAndGet()
            cancelGenerationFailure?.let { throw it }
            return if (cancelled.compareAndSet(false, true)) 1 else 0
        }

        fun succeed(payload: ByteArray) {
            val work = pending.getAndSet(null)
            assertNotNull(work)
            work!!
            work.executor.execute {
                work.callback.onComplete(
                    ClientProofCompletion.Success(
                        1,
                        work.generation,
                        ClientProofKind.STREAMING,
                        payload,
                    ),
                )
            }
        }

        fun fail(cause: Throwable) {
            val work = pending.getAndSet(null)
            assertNotNull(work)
            work!!
            work.executor.execute {
                work.callback.onComplete(
                    ClientProofCompletion.SigningFailed(
                        1,
                        work.generation,
                        ClientProofKind.STREAMING,
                        cause,
                    ),
                )
            }
        }
    }

    private class FakeAdmissionCodec(
        private val responseHostId: ByteArray,
    ) : StreamingAdmissionCodec {
        val admissionHash = ByteArray(32) { (it + 5).toByte() }
        val admission = byteArrayOf(2, 4, 6, 8)
        val batch = byteArrayOf(1, 3, 5, 7, 9)
        val lastRequest = AtomicReference<StreamingAdmissionRequest>()
        val lastSoftwareVersionReference = AtomicReference(ByteArray(0))
        var prepareAction: ((ByteArray) -> Unit)? = null
        var decodeAction: (() -> Unit)? = null

        override fun prepare(
            capabilityBits: Long,
            softwareVersionUtf8: ByteArray,
        ): StreamingAdmissionRequest {
            assertEquals(0x3f, capabilityBits)
            lastSoftwareVersionReference.set(softwareVersionUtf8)
            prepareAction?.invoke(softwareVersionUtf8)
            assertArrayEquals("Artemis/test".toByteArray(), softwareVersionUtf8)
            return StreamingAdmissionRequest(admission, admissionHash).also {
                lastRequest.set(it)
            }
        }

        override fun assembleProofFirst(
            scheme: CredentialScheme,
            proofPayload: ByteArray,
            admissionRequest: ByteArray,
        ): ByteArray {
            assertEquals(CredentialScheme.ECDSA_P256_SHA256, scheme)
            assertArrayEquals(byteArrayOf(9, 8, 7), proofPayload)
            assertArrayEquals(admission, admissionRequest)
            return batch.clone()
        }

        override fun decodeResponse(responseBytes: ByteArray): StreamingAdmissionResponse {
            assertEquals(122, responseBytes.size)
            decodeAction?.invoke()
            return StreamingAdmissionResponse(
                0x3f,
                responseHostId,
                65536,
                16777216,
            )
        }
    }

    /**
     * Fatal test signal with stable instance identity across multiple cancellation hooks.
     */
    private class TestVirtualMachineError : VirtualMachineError()

    private companion object {
        fun waitUntil(
            timeoutMillis: Long = 5_000,
            condition: () -> Boolean,
        ): Boolean {
            val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis)
            while (System.nanoTime() < deadline) {
                if (condition()) {
                    return true
                }
                Thread.sleep(5)
            }
            return condition()
        }
    }
}
