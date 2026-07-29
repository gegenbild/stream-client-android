package com.limelight.nvstream.quic

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * Exercises process-owned Streaming actor construction, state, and terminal cleanup.
 */
class StreamingSessionRuntimeTest {
    /**
     * Verifies a known Host reaches the existing actor with defensive, canonical arguments and
     * remains runtime-owned after admission succeeds.
     */
    @Test
    fun knownHostStartsAndPublishesReadyState() {
        val version = "Artemis/test".toByteArray(StandardCharsets.UTF_8)
        val request =
            StreamingSessionRequest(
                HOST_ID,
                "[2001:DB8::7]",
                47989,
                0x3f,
                version,
            )
        version.fill(0)
        val factory = FakeStreamingActorFactory()
        val lookup = MutableBindingLookup(testBinding())
        val states = ArrayList<StreamingSessionSnapshot>()
        val runtime = runtime(lookup, factory)
        try {
            val result =
                runtime.startStreamingSession(request) {
                    states.add(it)
                }
            val handle = startedHandle(result)
            val actor = factory.actors.single()

            assertArrayEquals(HOST_ID, lookup.lastHostId)
            assertEquals("2001:db8::7", actor.routeHost)
            assertEquals(47989, actor.port)
            assertEquals(0x3f, actor.capabilityBits)
            assertEquals("Artemis/test", actor.softwareVersion)
            assertTrue(actor.binding.contentEquals(testBinding()))
            assertEquals(1, actor.startCalls.get())
            assertEquals(StreamingSessionState.STARTING, handle.snapshot.state)
            assertEquals(listOf(StreamingSessionState.STARTING), states.map { it.state })

            val response = admissionResponse()
            actor.ready(response)

            assertEquals(StreamingSessionState.READY, handle.snapshot.state)
            assertEquals(41L, handle.snapshot.generation)
            assertSame(response, handle.snapshot.response)
            assertNull(handle.snapshot.failure)
            assertEquals(
                listOf(StreamingSessionState.STARTING, StreamingSessionState.READY),
                states.map { it.state },
            )

            runtime.close()
            assertEquals(1, actor.closeCalls.get())
            assertEquals(StreamingSessionState.CLOSED, handle.snapshot.state)
            assertEquals(41L, handle.snapshot.generation)
            assertNull(handle.snapshot.response)
        } finally {
            runtime.close()
        }
    }

    /**
     * Verifies an absent or mismatched durable binding fails closed without constructing an actor
     * and releases the Host reservation for a later valid attempt.
     */
    @Test
    fun unknownOrMismatchedHostNeverConstructsActor() {
        val lookup = MutableBindingLookup(null)
        val factory = FakeStreamingActorFactory()
        val runtime = runtime(lookup, factory)
        try {
            assertEquals(
                StreamingSessionStartResult.UnknownHost,
                runtime.startStreamingSession(request()),
            )
            assertTrue(factory.actors.isEmpty())

            lookup.binding = testBinding(ByteArray(16) { 77 })
            assertEquals(
                StreamingSessionStartResult.FailedToStart,
                runtime.startStreamingSession(request()),
            )
            assertTrue(factory.actors.isEmpty())

            lookup.binding = testBinding()
            val handle = startedHandle(runtime.startStreamingSession(request()))
            assertEquals(1, factory.actors.size)
            handle.close()
        } finally {
            runtime.close()
        }
    }

    /**
     * Verifies the cryptographic Host ID, rather than a route, excludes concurrent duplicates and
     * that caller close releases the reservation.
     */
    @Test
    fun duplicateHostIsRejectedUntilFirstHandleCloses() {
        val lookupEntered = CountDownLatch(1)
        val releaseLookup = CountDownLatch(1)
        val factory = FakeStreamingActorFactory()
        val runtime =
            runtime(
                HostSecurityBindingLookup {
                    lookupEntered.countDown()
                    check(releaseLookup.await(5, TimeUnit.SECONDS)) {
                        "Timed out waiting to release test binding lookup"
                    }
                    testBinding()
                },
                factory,
            )
        val firstResult = AtomicReference<StreamingSessionStartResult?>()
        val firstThread =
            Thread {
                firstResult.set(runtime.startStreamingSession(request("first.local")))
            }
        firstThread.start()
        try {
            assertTrue(lookupEntered.await(5, TimeUnit.SECONDS))

            assertEquals(
                StreamingSessionStartResult.AlreadyActive,
                runtime.startStreamingSession(request("second.local")),
            )
            assertTrue(factory.actors.isEmpty())

            releaseLookup.countDown()
            firstThread.join(5_000)
            assertFalse(firstThread.isAlive)
            val first = startedHandle(requireNotNull(firstResult.get()))
            assertEquals(1, factory.actors.size)

            first.close()
            val replacement =
                startedHandle(runtime.startStreamingSession(request("second.local")))
            assertEquals(2, factory.actors.size)
            replacement.close()
        } finally {
            releaseLookup.countDown()
            firstThread.join(5_000)
            runtime.close()
        }
    }

    /**
     * Verifies caller close is idempotent, closes the actor exactly once, publishes CLOSED, and
     * ignores stale actor events.
     */
    @Test
    fun handleCloseIsIdempotentAndWinsLaterActorEvents() {
        val factory = FakeStreamingActorFactory()
        val states = ArrayList<StreamingSessionSnapshot>()
        val runtime = runtime(MutableBindingLookup(testBinding()), factory)
        try {
            val handle =
                startedHandle(
                    runtime.startStreamingSession(request()) {
                        states.add(it)
                    },
                )
            val actor = factory.actors.single()

            handle.close()
            handle.close()
            actor.fail(StreamingConnectionFailure.TRANSPORT_CLOSED)

            assertEquals(1, actor.closeCalls.get())
            assertEquals(StreamingSessionState.CLOSED, handle.snapshot.state)
            assertNull(handle.snapshot.failure)
            assertEquals(
                listOf(StreamingSessionState.STARTING, StreamingSessionState.CLOSED),
                states.map { it.state },
            )
        } finally {
            runtime.close()
        }
    }

    /**
     * Verifies actor failure removes runtime ownership before callback publication, retains only
     * a sanitized terminal category, and cannot disturb a replacement session.
     */
    @Test
    fun actorFailureCleansSessionBeforePublishingTerminalState() {
        val callbacks = ArrayDeque<Runnable>()
        val factory = FakeStreamingActorFactory()
        val states = ArrayList<StreamingSessionSnapshot>()
        val runtime =
            runtime(
                MutableBindingLookup(testBinding()),
                factory,
                Executor { callbacks.addLast(it) },
            )
        try {
            val failedHandle =
                startedHandle(
                    runtime.startStreamingSession(request()) {
                        states.add(it)
                    },
                )
            drain(callbacks)
            val failedActor = factory.actors.single()
            failedActor.ready(admissionResponse())
            drain(callbacks)
            failedActor.fail(StreamingConnectionFailure.PROTOCOL_FAILED)

            assertEquals(StreamingSessionState.FAILED, failedHandle.snapshot.state)
            assertEquals(
                StreamingConnectionFailure.PROTOCOL_FAILED,
                failedHandle.snapshot.failure,
            )
            assertNull(failedHandle.snapshot.response)
            assertTrue(states.none { it.state == StreamingSessionState.FAILED })

            val replacementHandle =
                startedHandle(runtime.startStreamingSession(request("replacement.local")))
            assertEquals(2, factory.actors.size)

            failedActor.ready(admissionResponse())
            assertEquals(StreamingSessionState.FAILED, failedHandle.snapshot.state)
            assertEquals(StreamingSessionState.STARTING, replacementHandle.snapshot.state)

            drain(callbacks)
            assertEquals(StreamingSessionState.FAILED, states.last().state)
            replacementHandle.close()
            drain(callbacks)
        } finally {
            runtime.close()
            drain(callbacks)
        }
    }

    /**
     * Verifies actor construction and start rejection both fail closed, close any constructed
     * actor, and free the Host reservation for retry.
     */
    @Test
    fun factoryFailureAndStartRejectionReleaseReservation() {
        val factory = FakeStreamingActorFactory(failConstruction = true)
        val runtime = runtime(MutableBindingLookup(testBinding()), factory)
        try {
            assertEquals(
                StreamingSessionStartResult.FailedToStart,
                runtime.startStreamingSession(request()),
            )
            assertTrue(factory.actors.isEmpty())

            factory.failConstruction.set(false)
            factory.startResult.set(false)
            val states = ArrayList<StreamingSessionSnapshot>()
            assertEquals(
                StreamingSessionStartResult.FailedToStart,
                runtime.startStreamingSession(request()) {
                    states.add(it)
                },
            )
            val rejected = factory.actors.single()
            assertEquals(1, rejected.startCalls.get())
            assertEquals(1, rejected.closeCalls.get())
            assertEquals(
                listOf(StreamingSessionState.STARTING, StreamingSessionState.FAILED),
                states.map { it.state },
            )
            assertEquals(
                StreamingConnectionFailure.START_FAILED,
                states.last().failure,
            )

            factory.startResult.set(true)
            val replacement = startedHandle(runtime.startStreamingSession(request()))
            assertEquals(2, factory.actors.size)
            replacement.close()
        } finally {
            runtime.close()
        }
    }

    /**
     * Verifies a terminal actor callback that wins before start returns cannot produce a stale
     * successful handle.
     */
    @Test
    fun synchronousStartFailureCannotReturnStartedHandle() {
        val factory = FakeStreamingActorFactory(failDuringStart = true)
        val states = ArrayList<StreamingSessionSnapshot>()
        val runtime = runtime(MutableBindingLookup(testBinding()), factory)
        try {
            assertEquals(
                StreamingSessionStartResult.FailedToStart,
                runtime.startStreamingSession(request()) {
                    states.add(it)
                },
            )
            val actor = factory.actors.single()
            assertEquals(1, actor.startCalls.get())
            assertEquals(1, actor.closeCalls.get())
            assertEquals(
                listOf(StreamingSessionState.STARTING, StreamingSessionState.FAILED),
                states.map { it.state },
            )

            factory.failDuringStart.set(false)
            val replacement = startedHandle(runtime.startStreamingSession(request()))
            replacement.close()
        } finally {
            runtime.close()
        }
    }

    private class MutableBindingLookup(
        @Volatile
        var binding: HostSecurityBinding?,
    ) : HostSecurityBindingLookup {
        @Volatile
        var lastHostId: ByteArray? = null

        override fun loadByHostId(hostId: ByteArray): HostSecurityBinding? {
            lastHostId = hostId.clone()
            return binding
        }
    }

    private class FakeStreamingActorFactory(
        failConstruction: Boolean = false,
        startResult: Boolean = true,
        failDuringStart: Boolean = false,
    ) : StreamingSessionActorFactory {
        val failConstruction = AtomicBoolean(failConstruction)
        val startResult = AtomicBoolean(startResult)
        val failDuringStart = AtomicBoolean(failDuringStart)
        val actors = ArrayList<FakeStreamingActor>()

        override fun create(
            routeHost: String,
            port: Int,
            binding: HostSecurityBinding,
            capabilityBits: Long,
            softwareVersionUtf8: ByteArray,
            listener: StreamingConnectionListener,
        ): StreamingSessionActor {
            if (failConstruction.get()) {
                throw IllegalStateException("native unavailable")
            }
            val actor =
                FakeStreamingActor(
                    routeHost,
                    port,
                    binding,
                    capabilityBits,
                    String(softwareVersionUtf8, StandardCharsets.UTF_8),
                    listener,
                    startResult,
                    failDuringStart,
                )
            actors.add(actor)
            return actor
        }
    }

    private class FakeStreamingActor(
        val routeHost: String,
        val port: Int,
        val binding: HostSecurityBinding,
        val capabilityBits: Long,
        val softwareVersion: String,
        private val listener: StreamingConnectionListener,
        private val startResult: AtomicBoolean,
        private val failDuringStart: AtomicBoolean,
    ) : StreamingSessionActor {
        val startCalls = AtomicInteger()
        val closeCalls = AtomicInteger()

        override fun start(): Boolean {
            startCalls.incrementAndGet()
            if (failDuringStart.get()) {
                fail(StreamingConnectionFailure.PROTOCOL_FAILED)
            }
            return startResult.get()
        }

        override fun close() {
            closeCalls.incrementAndGet()
        }

        fun ready(response: StreamingAdmissionResponse) {
            listener.onEvent(StreamingConnectionEvent.Ready(41, response))
        }

        fun fail(reason: StreamingConnectionFailure) {
            listener.onEvent(
                StreamingConnectionEvent.Failed(
                    41,
                    reason,
                    IllegalStateException("must not escape"),
                ),
            )
        }
    }

    private companion object {
        val HOST_ID = ByteArray(16) { (it + 1).toByte() }
        val HOST_IDENTITY = ByteArray(32) { (it + 33).toByte() }

        fun runtime(
            lookup: HostSecurityBindingLookup,
            factory: StreamingSessionActorFactory,
            callbackExecutor: Executor = Executor { it.run() },
        ): QuicSecurityRuntime =
            QuicSecurityRuntime.forTest(
                actorFactory =
                    PairingSessionActorFactory {
                        _,
                        _,
                        _,
                        _,
                        ->
                        throw AssertionError("Pairing actor must not be constructed")
                    },
                callbackExecutor = callbackExecutor,
                hostSecurityBindingLookup = lookup,
                streamingActorFactory = factory,
            )

        fun request(routeHost: String = "sunshine.local"): StreamingSessionRequest =
            StreamingSessionRequest(
                HOST_ID,
                routeHost,
                47989,
                0x3f,
                "Artemis/test".toByteArray(StandardCharsets.UTF_8),
            )

        fun testBinding(hostId: ByteArray = HOST_ID): HostSecurityBinding =
            HostSecurityBinding(
                hostId,
                HOST_IDENTITY,
                ByteArray(16) { (it + 65).toByte() },
                "test-alias",
                CredentialScheme.ECDSA_P256_SHA256,
                ByteArray(32) { (it + 81).toByte() },
                1,
                1,
                0x7f,
                HostSecurityBinding.VISIBILITY_SHARED,
                null,
            )

        fun admissionResponse(): StreamingAdmissionResponse =
            StreamingAdmissionResponse(
                0x3f,
                HOST_ID,
                65_536,
                16_777_216,
            )

        fun startedHandle(result: StreamingSessionStartResult): StreamingSessionHandle {
            assertTrue(result is StreamingSessionStartResult.Started)
            return (result as StreamingSessionStartResult.Started).handle
        }

        fun drain(callbacks: ArrayDeque<Runnable>) {
            while (callbacks.isNotEmpty()) {
                callbacks.removeFirst().run()
            }
        }
    }
}
