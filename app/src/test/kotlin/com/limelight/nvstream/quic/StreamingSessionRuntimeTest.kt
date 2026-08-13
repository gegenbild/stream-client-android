package com.limelight.nvstream.quic

import com.limelight.nvstream.quic.input.DirectDisplayInputSubmitResult
import com.limelight.nvstream.quic.input.DirectDisplayKeyUpdate
import com.limelight.nvstream.quic.input.DirectDisplayPointerUpdate
import com.limelight.nvstream.quic.input.DirectDisplayPointerPosition
import com.limelight.nvstream.quic.input.DirectDisplayTouchContact
import com.limelight.nvstream.quic.input.DirectDisplayTouchPhase
import com.limelight.nvstream.quic.input.DirectDisplayTouchUpdate
import com.limelight.nvstream.quic.transport.OpusAudioReceiveLimits
import com.limelight.nvstream.quic.transport.VideoReceiveLimits
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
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
                0x7f,
                version,
            )
        version.fill(0)
        val factory = FakeStreamingActorFactory()
        val lookup = MutableBindingLookup(testBinding())
        val states = ArrayList<StreamingSessionSnapshot>()
        val runtime = runtime(lookup, factory)
        try {
            val result =
                runtime.startStreamingSession(request, stateListener(states))
            val handle = startedHandle(result)
            val actor = factory.actors.single()

            assertArrayEquals(HOST_ID, lookup.lastHostId)
            assertEquals("2001:db8::7", actor.routeHost)
            assertEquals(47989, actor.port)
            assertEquals(0x7f, actor.capabilityBits)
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
            assertEquals("2001:db8::7", handle.snapshot.authenticatedRoute?.routeHost)
            assertEquals(47_989, handle.snapshot.authenticatedRoute?.quicPort)
            assertEquals(0x7f, handle.snapshot.negotiatedCapabilityBits)
            assertEquals(
                listOf(StreamingSessionState.STARTING, StreamingSessionState.READY),
                states.map { it.state },
            )

            runtime.close()
            assertEquals(1, actor.closeCalls.get())
            assertEquals(StreamingSessionState.CLOSED, handle.snapshot.state)
            assertEquals(41L, handle.snapshot.generation)
            assertNull(handle.snapshot.response)
            assertNull(handle.snapshot.authenticatedRoute)
        } finally {
            runtime.close()
        }
    }

    /**
     * Verifies a paired Host owns one runtime reservation while its enabled Routes race and only
     * the authenticated winner updates durable preference.
     */
    @Test
    fun pairedHostRoutesRaceInsideOneReservationAndRecordWinner() {
        val factory = FakeStreamingActorFactory()
        val delayedFallback = AtomicReference<(() -> Unit)?>(null)
        val loadHostReference = AtomicReference<ByteArray?>()
        val readyHostReference = AtomicReference<ByteArray?>()
        val recordedHost = AtomicReference<ByteArray?>()
        val recordedRoute = AtomicLong()
        val recordedCoordinateGeneration = AtomicLong()
        val recordedRouteHost = AtomicReference<String?>()
        val recordedQuicPort = AtomicInteger()
        val recordedTime = AtomicLong()
        val routeDirectory =
            object : PairedHostRouteDirectory {
                override fun loadRoutes(hostId: ByteArray): List<PairedHostRoute> {
                    loadHostReference.set(hostId)
                    return listOf(
                        pairedRoute(1, "lan.example", 47_989, priority = 0),
                        pairedRoute(
                            2,
                            "tunnel.example",
                            48_989,
                            priority = 1,
                            coordinateGeneration = 7,
                        ),
                    )
                }

                override fun recordRouteReady(
                    hostId: ByteArray,
                    routeId: Long,
                    coordinateGeneration: Long,
                    routeHost: String,
                    quicPort: Int,
                    readyAtEpochMillis: Long,
                ) {
                    readyHostReference.set(hostId)
                    recordedHost.set(hostId.clone())
                    recordedRoute.set(routeId)
                    recordedCoordinateGeneration.set(coordinateGeneration)
                    recordedRouteHost.set(routeHost)
                    recordedQuicPort.set(quicPort)
                    recordedTime.set(readyAtEpochMillis)
                }
            }
        val runtime =
            runtime(
                MutableBindingLookup(testBinding()),
                factory,
                routeDirectory = routeDirectory,
                routeRaceScheduler =
                    RouteRaceScheduler { delayMillis, command ->
                        assertEquals(150L, delayMillis)
                        delayedFallback.set(command)
                        java.io.Closeable { delayedFallback.compareAndSet(command, null) }
                    },
                wallClockEpochMillis = { 4567L },
            )
        try {
            val first = runtime.startStreamingSessionForPairedHost(HOST_ID)
            val handle = startedHandle(first)
            assertEquals(
                StreamingSessionStartResult.AlreadyActive,
                runtime.startStreamingSessionForPairedHost(HOST_ID),
            )
            assertEquals(1, factory.actors.size)
            assertTrue(checkNotNull(loadHostReference.get()).all { it == 0.toByte() })
            assertEquals(StreamingEarlyAdmissionPolicy.ALLOW, factory.actors[0].earlyAdmissionPolicy)

            delayedFallback.getAndSet(null)?.invoke()
            assertEquals(2, factory.actors.size)
            assertEquals("tunnel.example", factory.actors[1].routeHost)
            assertEquals(
                StreamingEarlyAdmissionPolicy.REQUIRE_ONE_RTT,
                factory.actors[1].earlyAdmissionPolicy,
            )
            factory.actors[1].ready(admissionResponse())

            assertEquals(StreamingSessionState.READY, handle.snapshot.state)
            assertEquals("tunnel.example", handle.snapshot.authenticatedRoute?.routeHost)
            assertEquals(48_989, handle.snapshot.authenticatedRoute?.quicPort)
            assertEquals(1, factory.actors[0].closeCalls.get())
            assertEquals(2L, recordedRoute.get())
            assertEquals(7L, recordedCoordinateGeneration.get())
            assertEquals("tunnel.example", recordedRouteHost.get())
            assertEquals(48_989, recordedQuicPort.get())
            assertEquals(4567L, recordedTime.get())
            assertArrayEquals(HOST_ID, recordedHost.get())
            assertTrue(checkNotNull(readyHostReference.get()).all { it == 0.toByte() })
            assertEquals(3L, handle.sendGetHostInfoRequest())
            assertEquals(0, factory.actors[0].hostInfoRequestCalls.get())
            assertEquals(1, factory.actors[1].hostInfoRequestCalls.get())
            handle.close()
        } finally {
            runtime.close()
        }
    }

    /**
     * Verifies a paired Host with no enabled Route starts no transport and releases its reservation.
     */
    @Test
    fun pairedHostWithoutEnabledRouteFailsBeforeTransportAndReleasesReservation() {
        val factory = FakeStreamingActorFactory()
        val routes =
            AtomicReference(
                listOf(pairedRoute(1, "disabled.example", 47_989, priority = 0, enabled = false)),
            )
        val directory =
            object : PairedHostRouteDirectory {
                override fun loadRoutes(hostId: ByteArray): List<PairedHostRoute> = routes.get()

                override fun recordRouteReady(
                    hostId: ByteArray,
                    routeId: Long,
                    coordinateGeneration: Long,
                    routeHost: String,
                    quicPort: Int,
                    readyAtEpochMillis: Long,
                ) = Unit
            }
        val runtime =
            runtime(
                MutableBindingLookup(testBinding()),
                factory,
                routeDirectory = directory,
            )
        try {
            assertEquals(
                StreamingSessionStartResult.FailedToStart,
                runtime.startStreamingSessionForPairedHost(HOST_ID),
            )
            assertTrue(factory.actors.isEmpty())

            routes.set(listOf(pairedRoute(2, "enabled.example", 48_989, priority = 0)))
            val handle = startedHandle(runtime.startStreamingSessionForPairedHost(HOST_ID))
            assertEquals(1, factory.actors.size)
            handle.close()
        } finally {
            runtime.close()
        }
    }

    /**
     * Verifies the runtime retains the exact actor-negotiated capability intersection instead of
     * exposing the wider Host advertisement.
     */
    @Test
    fun readyStateRetainsExactNegotiatedCapabilities() {
        val factory = FakeStreamingActorFactory()
        val runtime = runtime(MutableBindingLookup(testBinding()), factory)
        try {
            val handle = startedHandle(runtime.startStreamingSession(request()))
            val actor = factory.actors.single()
            val response = admissionResponse()
            val negotiated =
                response.capabilityBits and
                    StreamingAdmissionResponse.CAPABILITY_AUDIO_DATAGRAM.inv()

            actor.ready(response, negotiated)

            assertEquals(StreamingSessionState.READY, handle.snapshot.state)
            assertSame(response, handle.snapshot.response)
            assertEquals(negotiated, handle.snapshot.negotiatedCapabilityBits)
            assertEquals(
                0L,
                handle.snapshot.negotiatedCapabilityBits and
                    StreamingAdmissionResponse.CAPABILITY_AUDIO_DATAGRAM,
            )
        } finally {
            runtime.close()
        }
    }

    /**
     * Verifies the production listener serializes READY before promoted Control data and retains
     * every payload behind defensive-copy accessors.
     */
    @Test
    fun controlDataIsSerializedAfterReadyWithDefensiveOwnership() {
        val callbacks = ArrayDeque<Runnable>()
        val events = ArrayList<StreamingSessionEvent>()
        val factory = FakeStreamingActorFactory()
        val runtime =
            runtime(
                MutableBindingLookup(testBinding()),
                factory,
                Executor { callbacks.addLast(it) },
            )
        try {
            val handle =
                startedHandle(
                    runtime.startStreamingSession(request()) {
                        events.add(it)
                    },
                )
            val actor = factory.actors.single()
            val firstPayload = byteArrayOf(9, 8, 7)

            actor.ready(admissionResponse())
            actor.control(122, firstPayload, false)
            firstPayload.fill(42)

            assertTrue(events.isEmpty())
            assertEquals(StreamingSessionState.READY, handle.snapshot.state)
            drain(callbacks)
            assertEquals(3, events.size)
            assertTrue(events[0] is StreamingSessionEvent.StateChanged)
            assertTrue(events[1] is StreamingSessionEvent.StateChanged)
            assertTrue(events[2] is StreamingSessionEvent.ControlData)
            assertEquals(
                StreamingSessionState.STARTING,
                (events[0] as StreamingSessionEvent.StateChanged).snapshot.state,
            )
            assertEquals(
                StreamingSessionState.READY,
                (events[1] as StreamingSessionEvent.StateChanged).snapshot.state,
            )
            val first = events[2] as StreamingSessionEvent.ControlData
            assertEquals(HOST_ID_TEXT, first.hostId)
            assertEquals(41L, first.generation)
            assertEquals(122L, first.offset)
            assertEquals(3, first.size)
            assertFalse(first.fin)
            assertArrayEquals(byteArrayOf(9, 8, 7), first.copyData())
            val callerCopy = first.copyData()
            callerCopy.fill(0)
            assertArrayEquals(byteArrayOf(9, 8, 7), first.copyData())

            actor.control(125, byteArrayOf(6), true)
            drain(callbacks)
            val final = events.last() as StreamingSessionEvent.ControlData
            assertEquals(125L, final.offset)
            assertArrayEquals(byteArrayOf(6), final.copyData())
            assertTrue(final.fin)
        } finally {
            runtime.close()
            drain(callbacks)
        }
    }

    /**
     * Verifies a complete Video access unit is independently owned during its serialized callback
     * and overwritten immediately after the listener returns.
     */
    @Test
    fun deliveredVideoAccessUnitIsClearedAfterListenerReturns() {
        val observedBytes = AtomicReference<ByteArray>()
        val retainedEvent = AtomicReference<StreamingSessionEvent.VideoAccessUnit>()
        val factory = FakeStreamingActorFactory()
        val runtime = runtime(MutableBindingLookup(testBinding()), factory)
        try {
            startedHandle(
                runtime.startStreamingSession(request()) { event ->
                    if (event is StreamingSessionEvent.VideoAccessUnit) {
                        retainedEvent.set(event)
                        observedBytes.set(event.copyAccessUnit())
                    }
                },
            )
            val actor = factory.actors.single()
            actor.ready(admissionResponse())
            val accessUnit = byteArrayOf(0, 0, 0, 1, 0x65, 1, 2, 3)
            actor.videoAccessUnit(
                accessUnit,
                keyFrame = true,
                frameId = 41,
                codecConfigurationGeneration = 7,
            )
            assertArrayEquals(ByteArray(accessUnit.size), accessUnit)

            assertArrayEquals(
                byteArrayOf(0, 0, 0, 1, 0x65, 1, 2, 3),
                observedBytes.get(),
            )
            val delivered = retainedEvent.get()
            assertEquals(HOST_ID_TEXT, delivered.hostId)
            assertEquals(41L, delivered.generation)
            assertTrue(delivered.keyFrame)
            assertEquals(41L, delivered.frameId)
            assertEquals(7L, delivered.codecConfigurationGeneration)
            assertArrayEquals(ByteArray(8), delivered.copyAccessUnit())
        } finally {
            runtime.close()
        }
    }

    /**
     * Verifies a PCM block has single-owner callback lifetime and is overwritten after delivery.
     */
    @Test
    fun deliveredAudioPcmBlockIsClearedAfterListenerReturns() {
        val observedPcm = AtomicReference<ShortArray>()
        val retainedEvent = AtomicReference<StreamingSessionEvent.AudioPcmBlock>()
        val factory = FakeStreamingActorFactory()
        val runtime = runtime(MutableBindingLookup(testBinding()), factory)
        try {
            startedHandle(
                runtime.startStreamingSession(request()) { event ->
                    if (event is StreamingSessionEvent.AudioPcmBlock) {
                        retainedEvent.set(event)
                        observedPcm.set(event.copyInterleavedPcm())
                    }
                },
            )
            val actor = factory.actors.single()
            actor.ready(admissionResponse())
            val pcm =
                ShortArray(OpusAudioReceiveLimits.PCM_VALUES_PER_BLOCK) {
                    (it + 1).toShort()
                }

            actor.audioPcmBlock(
                pcm,
                firstPcmSampleIndex = 1_920,
                recoveredPacketCount = 1,
                concealedPacketCount = 2,
            )

            assertArrayEquals(
                ShortArray(OpusAudioReceiveLimits.PCM_VALUES_PER_BLOCK),
                pcm,
            )
            assertArrayEquals(
                ShortArray(OpusAudioReceiveLimits.PCM_VALUES_PER_BLOCK) {
                    (it + 1).toShort()
                },
                observedPcm.get(),
            )
            val delivered = retainedEvent.get()
            assertEquals(HOST_ID_TEXT, delivered.hostId)
            assertEquals(41L, delivered.generation)
            assertEquals(1_920L, delivered.firstPcmSampleIndex)
            assertEquals(1, delivered.recoveredPacketCount)
            assertEquals(2, delivered.concealedPacketCount)
            assertArrayEquals(
                ShortArray(OpusAudioReceiveLimits.PCM_VALUES_PER_BLOCK),
                delivered.copyInterleavedPcm(),
            )
        } finally {
            runtime.close()
        }
    }

    /**
     * Verifies a queued PCM burst retains only the oldest consumable and newest block, keeps an
     * intervening Control callback ordered, exposes a sample-index reanchor gap, and clears drops.
     */
    @Test
    fun queuedAudioBurstUsesNewestWinsWithoutMailboxFailure() {
        val callbacks = ArrayDeque<Runnable>()
        val publications = ArrayList<String>()
        val observedPcm = ArrayList<ShortArray>()
        val pcmReferences = ArrayList<ShortArray>()
        val factory = FakeStreamingActorFactory()
        val runtime =
            runtime(
                MutableBindingLookup(testBinding()),
                factory,
                Executor(callbacks::addLast),
            )
        try {
            val handle =
                startedHandle(
                    runtime.startStreamingSession(request()) { event ->
                        when (event) {
                            is StreamingSessionEvent.AudioPcmBlock -> {
                                publications.add("audio:${event.firstPcmSampleIndex}")
                                observedPcm.add(event.copyInterleavedPcm())
                            }

                            is StreamingSessionEvent.ControlData -> {
                                publications.add("control")
                            }

                            else -> {
                                Unit
                            }
                        }
                    },
                )
            val actor = factory.actors.single()
            drain(callbacks)
            actor.ready(admissionResponse())
            drain(callbacks)
            assertEquals(3L, handle.sendSessionReadyRequest(sessionReadyRequest()))

            for (blockIndex in 0..1) {
                val pcm =
                    ShortArray(OpusAudioReceiveLimits.PCM_VALUES_PER_BLOCK) {
                        (blockIndex + 1).toShort()
                    }
                pcmReferences.add(pcm)
                actor.audioPcmBlock(
                    pcm,
                    firstPcmSampleIndex =
                        blockIndex.toLong() *
                            OpusAudioReceiveLimits.BLOCK_SAMPLES_PER_CHANNEL,
                    recoveredPacketCount = blockIndex,
                    concealedPacketCount = 0,
                )
            }
            actor.control(122, byteArrayOf(9), false)
            for (blockIndex in 2..9) {
                val pcm =
                    ShortArray(OpusAudioReceiveLimits.PCM_VALUES_PER_BLOCK) {
                        (blockIndex + 1).toShort()
                    }
                pcmReferences.add(pcm)
                actor.audioPcmBlock(
                    pcm,
                    firstPcmSampleIndex =
                        blockIndex.toLong() *
                            OpusAudioReceiveLimits.BLOCK_SAMPLES_PER_CHANNEL,
                    recoveredPacketCount = blockIndex,
                    concealedPacketCount = 0,
                )
            }

            assertTrue(pcmReferences[0].any { it != 0.toShort() })
            assertTrue(
                pcmReferences.subList(1, 9).all { pcm ->
                    pcm.all { it == 0.toShort() }
                },
            )
            assertTrue(pcmReferences[9].any { it != 0.toShort() })
            assertEquals(0, actor.resourceLimitCloseCalls.get())
            assertEquals(StreamingSessionState.READY, handle.snapshot.state)

            drain(callbacks)

            assertEquals(
                listOf(
                    "audio:0",
                    "control",
                    "audio:${9L * OpusAudioReceiveLimits.BLOCK_SAMPLES_PER_CHANNEL}",
                ),
                publications,
            )
            assertEquals(listOf(1.toShort(), 10.toShort()), observedPcm.map { it[0] })
            assertTrue(
                pcmReferences.all { pcm -> pcm.all { it == 0.toShort() } },
            )
            assertEquals(0, actor.resourceLimitCloseCalls.get())
            assertEquals(StreamingSessionState.READY, handle.snapshot.state)
        } finally {
            runtime.close()
            drain(callbacks)
        }
    }

    /**
     * Verifies Audio is dropped rather than terminating the session when the sole Audio callback is
     * executing and a non-Audio callback occupies the remaining event slot.
     */
    @Test
    fun audioWithoutReplaceableSlotDropsInsteadOfFailingMailbox() {
        val callbacks = ArrayDeque<Runnable>()
        val audioEntered = CountDownLatch(1)
        val releaseAudio = CountDownLatch(1)
        val factory = FakeStreamingActorFactory()
        val runtime =
            runtime(
                MutableBindingLookup(testBinding()),
                factory,
                Executor(callbacks::addLast),
                pendingCallbackEvents = 2,
                pendingControlBytes = OpusAudioReceiveLimits.PIPELINE_BYTES,
            )
        var drainThread: Thread? = null
        try {
            val handle =
                startedHandle(
                    runtime.startStreamingSession(request()) { event ->
                        if (event is StreamingSessionEvent.AudioPcmBlock) {
                            audioEntered.countDown()
                            releaseAudio.await(5, TimeUnit.SECONDS)
                        }
                    },
                )
            val actor = factory.actors.single()
            drain(callbacks)
            actor.ready(admissionResponse())
            drain(callbacks)

            val executingPcm =
                ShortArray(OpusAudioReceiveLimits.PCM_VALUES_PER_BLOCK) { 1 }
            actor.audioPcmBlock(executingPcm, 0, 0, 0)
            val drain = callbacks.removeFirst()
            drainThread = Thread(drain, "runtime-audio-drain-test").apply(Thread::start)
            assertTrue(audioEntered.await(5, TimeUnit.SECONDS))

            actor.control(122, byteArrayOf(7), false)
            val droppedPcm =
                ShortArray(OpusAudioReceiveLimits.PCM_VALUES_PER_BLOCK) { 2 }
            actor.audioPcmBlock(
                droppedPcm,
                OpusAudioReceiveLimits.BLOCK_SAMPLES_PER_CHANNEL.toLong(),
                0,
                0,
            )

            assertTrue(droppedPcm.all { it == 0.toShort() })
            assertEquals(0, actor.resourceLimitCloseCalls.get())
            assertEquals(StreamingSessionState.READY, handle.snapshot.state)
            releaseAudio.countDown()
            drainThread.join(5_000)
            assertFalse(drainThread.isAlive)
            assertTrue(executingPcm.all { it == 0.toShort() })
        } finally {
            releaseAudio.countDown()
            drainThread?.join(5_000)
            runtime.close()
            drain(callbacks)
        }
    }

    /**
     * Verifies terminal replacement clears both retained PCM mailbox slots before the terminal
     * callback is delivered.
     */
    @Test
    fun terminalStateClearsQueuedAudioMailboxSlots() {
        val callbacks = ArrayDeque<Runnable>()
        val states = ArrayList<StreamingSessionSnapshot>()
        val factory = FakeStreamingActorFactory()
        val runtime =
            runtime(
                MutableBindingLookup(testBinding()),
                factory,
                Executor(callbacks::addLast),
            )
        try {
            val handle =
                startedHandle(
                    runtime.startStreamingSession(request(), stateListener(states)),
                )
            val actor = factory.actors.single()
            drain(callbacks)
            actor.ready(admissionResponse())
            drain(callbacks)
            val first = ShortArray(OpusAudioReceiveLimits.PCM_VALUES_PER_BLOCK) { 3 }
            val second = ShortArray(OpusAudioReceiveLimits.PCM_VALUES_PER_BLOCK) { 4 }
            actor.audioPcmBlock(first, 0, 0, 0)
            actor.audioPcmBlock(
                second,
                OpusAudioReceiveLimits.BLOCK_SAMPLES_PER_CHANNEL.toLong(),
                0,
                0,
            )

            handle.close()

            assertTrue(first.all { it == 0.toShort() })
            assertTrue(second.all { it == 0.toShort() })
            assertEquals(StreamingSessionState.CLOSED, handle.snapshot.state)
            drain(callbacks)
            assertEquals(StreamingSessionState.CLOSED, states.last().state)
        } finally {
            runtime.close()
            drain(callbacks)
        }
    }

    /**
     * Verifies typed persisted Host information and Host PING requests retain generation,
     * cryptographic Host key, and defensive token ownership through the runtime mailbox.
     */
    @Test
    fun typedControlEventsForwardOnlyForCurrentReadyGeneration() {
        val events = ArrayList<StreamingSessionEvent>()
        val factory = FakeStreamingActorFactory()
        val runtime = runtime(MutableBindingLookup(testBinding()), factory)
        try {
            val result =
                runtime.startStreamingSession(
                    request(),
                    StreamingSessionListener(events::add),
                )
            startedHandle(result)
            val actor = factory.actors.single()
            actor.ready(admissionResponse())
            val response = hostInfoResponse()
            actor.hostInfo(response)
            val token = byteArrayOf(9, 8, 7)
            actor.hostPing(11, token)
            token.fill(0)

            assertEquals(4, events.size)
            val hostInfo = events[2] as StreamingSessionEvent.HostInfoUpdated
            assertEquals(HOST_ID_TEXT, hostInfo.hostId)
            assertEquals(41L, hostInfo.generation)
            assertSame(response, hostInfo.response)
            val ping = events[3] as StreamingSessionEvent.HostPingRequest
            assertEquals(HOST_ID_TEXT, ping.hostId)
            assertEquals(41L, ping.generation)
            assertEquals(11L, ping.correlationId)
            assertArrayEquals(byteArrayOf(9, 8, 7), ping.copyToken())

            actor.hostInfo(response, generation = 42)
            assertEquals(4, events.size)
        } finally {
            runtime.close()
        }
    }

    /**
     * Verifies typed Display Catalog snapshots and failures retain current Host ownership while
     * stale-generation events are dropped.
     */
    @Test
    fun typedDisplayCatalogEventsForwardOnlyForCurrentReadyGeneration() {
        val events = ArrayList<StreamingSessionEvent>()
        val factory = FakeStreamingActorFactory()
        val runtime = runtime(MutableBindingLookup(testBinding()), factory)
        try {
            startedHandle(
                runtime.startStreamingSession(
                    request(),
                    StreamingSessionListener(events::add),
                ),
            )
            val actor = factory.actors.single()
            actor.ready(admissionResponse())
            val snapshot =
                DisplayCatalogSnapshot(
                    3,
                    7,
                    listOf(displayTarget()),
                )

            actor.displayCatalog(snapshot)
            actor.displayCatalogFailure(4, ProtocolV1FailureStatus.INTERNAL)

            assertEquals(4, events.size)
            val received = events[2] as StreamingSessionEvent.DisplayCatalogReceived
            assertEquals(HOST_ID_TEXT, received.hostId)
            assertEquals(41L, received.generation)
            assertSame(snapshot, received.snapshot)
            val failed = events[3] as StreamingSessionEvent.DisplayCatalogRequestFailed
            assertEquals(HOST_ID_TEXT, failed.hostId)
            assertEquals(41L, failed.generation)
            assertEquals(4L, failed.correlationId)
            assertEquals(ProtocolV1FailureStatus.INTERNAL, failed.status)

            actor.displayCatalog(snapshot, generation = 42)
            actor.displayCatalogFailure(
                5,
                ProtocolV1FailureStatus.CONFLICT,
                generation = 42,
            )
            assertEquals(4, events.size)
        } finally {
            runtime.close()
        }
    }

    /**
     * Verifies typed direct-session successes and failures retain current Host ownership while
     * stale-generation events are dropped.
     */
    @Test
    fun typedDirectSessionEventsForwardOnlyForCurrentReadyGeneration() {
        val events = ArrayList<StreamingSessionEvent>()
        val factory = FakeStreamingActorFactory()
        val runtime = runtime(MutableBindingLookup(testBinding()), factory)
        try {
            startedHandle(
                runtime.startStreamingSession(
                    request(),
                    StreamingSessionListener(events::add),
                ),
            )
            val actor = factory.actors.single()
            actor.ready(admissionResponse())
            val request = startSessionRequest()
            val response = startSessionResponse()
            val readyRequest = sessionReadyRequest()
            val readySessionId = readyRequest.copySessionId()
            val idrRequest =
                try {
                    RequestIdrRequest(
                        readySessionId,
                        0,
                        QuicVideoRepair.IDR,
                    )
                } finally {
                    readySessionId.fill(0)
                }
            val idrResponse = RequestIdrResponse(7, QuicVideoRepair.IDR)

            actor.startSessionSucceeded(request, response)
            actor.startSessionFailure(request, 4, ProtocolV1FailureStatus.CONFLICT)
            actor.sessionReadySucceeded(readyRequest, 5)
            actor.sessionReadyFailure(
                readyRequest,
                6,
                ProtocolV1FailureStatus.UNSUPPORTED_CONFIG,
            )
            actor.requestIdrSucceeded(idrRequest, idrResponse)
            actor.requestIdrFailure(
                idrRequest,
                8,
                ProtocolV1FailureStatus.CONFLICT,
            )

            assertEquals(8, events.size)
            val started = events[2] as StreamingSessionEvent.StartSessionSucceeded
            assertEquals(HOST_ID_TEXT, started.hostId)
            assertEquals(41L, started.generation)
            assertSame(request, started.request)
            assertSame(response, started.response)
            val startFailed = events[3] as StreamingSessionEvent.StartSessionRequestFailed
            assertSame(request, startFailed.request)
            assertEquals(4L, startFailed.correlationId)
            assertEquals(ProtocolV1FailureStatus.CONFLICT, startFailed.status)
            val ready = events[4] as StreamingSessionEvent.SessionReadySucceeded
            assertSame(readyRequest, ready.request)
            assertEquals(5L, ready.correlationId)
            val readyFailed = events[5] as StreamingSessionEvent.SessionReadyRequestFailed
            assertSame(readyRequest, readyFailed.request)
            assertEquals(6L, readyFailed.correlationId)
            assertEquals(ProtocolV1FailureStatus.UNSUPPORTED_CONFIG, readyFailed.status)
            val idrSucceeded = events[6] as StreamingSessionEvent.RequestIdrSucceeded
            assertSame(idrRequest, idrSucceeded.request)
            assertSame(idrResponse, idrSucceeded.response)
            val idrFailed = events[7] as StreamingSessionEvent.RequestIdrRequestFailed
            assertSame(idrRequest, idrFailed.request)
            assertEquals(8L, idrFailed.correlationId)
            assertEquals(ProtocolV1FailureStatus.CONFLICT, idrFailed.status)

            actor.startSessionSucceeded(request, response, generation = 42)
            actor.startSessionFailure(
                request,
                7,
                ProtocolV1FailureStatus.INTERNAL,
                generation = 42,
            )
            actor.sessionReadySucceeded(readyRequest, 8, generation = 42)
            actor.sessionReadyFailure(
                readyRequest,
                9,
                ProtocolV1FailureStatus.INVALID_STATE,
                generation = 42,
            )
            actor.requestIdrSucceeded(idrRequest, idrResponse, generation = 42)
            actor.requestIdrFailure(
                idrRequest,
                10,
                ProtocolV1FailureStatus.CONFLICT,
                generation = 42,
            )
            assertEquals(8, events.size)
        } finally {
            runtime.close()
        }
    }

    /**
     * Verifies the runtime admits one active-plus-successor callback overlap, publishes commit
     * before successor media, and lowers back to one generation only after that commit callback.
     */
    @Test
    fun replacementOverlapBudgetIsFencedByCommittedCallback() {
        val callbacks = ArrayDeque<Runnable>()
        val events = ArrayList<StreamingSessionEvent>()
        val factory = FakeStreamingActorFactory()
        val runtime =
            runtime(
                MutableBindingLookup(testBinding()),
                factory,
                Executor(callbacks::addLast),
            )
        try {
            val handle =
                startedHandle(
                    runtime.startStreamingSession(request()) {
                        events.add(it)
                    },
                )
            val actor = factory.actors.single()
            drain(callbacks)
            actor.ready(admissionResponse())
            drain(callbacks)

            val predecessorReady =
                sessionReadyRequest(VideoReceiveLimits.MINIMUM_ACCESS_UNIT_BYTES)
            assertEquals(3L, handle.sendSessionReadyRequest(predecessorReady))
            val successorRequest = startSessionRequest(displaySeed = 81)
            val preparation = replacementPreparation()
            val successorReady =
                replacementReadyRequest(
                    preparation,
                    VideoReceiveLimits.MINIMUM_ACCESS_UNIT_BYTES,
                )
            assertEquals(3L, handle.prepareSessionReplacement(successorRequest))
            actor.replacementPrepared(successorRequest, preparation)
            assertEquals(3L, handle.commitSessionReplacement(successorReady))

            actor.control(
                122,
                ByteArray(VideoReceiveLimits.CONTROL_CALLBACK_HEADROOM_BYTES),
                false,
            )
            repeat(VideoReceiveLimits.MAXIMUM_IN_FLIGHT_FRAMES) { index ->
                actor.videoAccessUnit(
                    ByteArray(VideoReceiveLimits.MINIMUM_ACCESS_UNIT_BYTES),
                    keyFrame = index == 0,
                    frameId = 101L + index,
                    codecConfigurationGeneration = 7,
                )
            }
            actor.replacementCommitted(
                startSessionResponse(),
                preparation,
                successorReady,
                correlationId = 6,
                directInputReady = false,
            )
            repeat(VideoReceiveLimits.MAXIMUM_IN_FLIGHT_FRAMES) { index ->
                actor.videoAccessUnit(
                    ByteArray(VideoReceiveLimits.MINIMUM_ACCESS_UNIT_BYTES),
                    keyFrame = index == 0,
                    frameId = 201L + index,
                    codecConfigurationGeneration = 7,
                )
            }
            actor.control(
                122L + VideoReceiveLimits.CONTROL_CALLBACK_HEADROOM_BYTES,
                ByteArray(VideoReceiveLimits.CONTROL_CALLBACK_HEADROOM_BYTES),
                false,
            )

            assertEquals(0, actor.resourceLimitCloseCalls.get())
            assertNull(handle.prepareSessionReplacement(successorRequest))
            drain(callbacks)
            assertEquals(0, actor.resourceLimitCloseCalls.get())
            val committedIndex =
                events.indexOfFirst {
                    it is StreamingSessionEvent.SessionReplacementCommitted
                }
            val successorFrameIndex =
                events.indexOfFirst {
                    it is StreamingSessionEvent.VideoAccessUnit && it.frameId == 201L
                }
            assertTrue(committedIndex >= 0)
            assertTrue(committedIndex < successorFrameIndex)
            assertEquals(3L, handle.prepareSessionReplacement(successorRequest))
            assertEquals(2, actor.replacementPrepareCalls.get())

            actor.replacementInputReady(preparation.successor.sessionWireId)
            drain(callbacks)
            val inputReady =
                events.last() as StreamingSessionEvent.SessionReplacementInputReady
            assertEquals(preparation.successor.sessionWireId, inputReady.sessionWireId)
        } finally {
            runtime.close()
            drain(callbacks)
        }
    }

    /**
     * Verifies the public handle routes typed non-blocking Control and input writes only to its
     * exact current READY actor and defensively owns every caller array accepted by typed methods.
     */
    @Test
    fun readyHandleRoutesOutboundControlAndRejectsStaleReplacement() {
        val factory = FakeStreamingActorFactory()
        val runtime = runtime(MutableBindingLookup(testBinding()), factory)
        try {
            val handle = startedHandle(runtime.startStreamingSession(request()))
            val actor = factory.actors.single()
            assertNull(handle.sendGetHostInfoRequest())
            assertNull(handle.sendGetDisplayListRequest())
            assertNull(handle.sendStartSessionRequest(startSessionRequest()))
            assertNull(handle.sendSessionReadyRequest(sessionReadyRequest()))
            assertNull(handle.requestIdr())
            assertNull(handle.requestFreshIdr())
            assertFalse(handle.confirmVideoRecovery(1))
            val keyUpdate = DirectDisplayKeyUpdate(0x0007, 0x0004, true, 0)
            val scrollUpdate = DirectDisplayPointerUpdate.Scroll(DirectDisplayPointerPosition(1000, 2000), 120, -15)
            val touchUpdate =
                DirectDisplayTouchUpdate(
                    DirectDisplayTouchPhase.MOVE,
                    DirectDisplayTouchContact(
                        contactId = 7L,
                        normalizedX = 100,
                        normalizedY = 200,
                        normalizedPressure = 300,
                        normalizedMajor = 400,
                        normalizedMinor = 200,
                        rotationCentidegrees = -250,
                    ),
                )
            assertEquals(
                DirectDisplayInputSubmitResult.NOT_READY,
                handle.sendDirectDisplayKey(keyUpdate),
            )
            assertEquals(
                DirectDisplayInputSubmitResult.NOT_READY,
                handle.sendDirectDisplayPointer(scrollUpdate),
            )
            assertEquals(
                DirectDisplayInputSubmitResult.NOT_READY,
                handle.sendDirectDisplayTouch(touchUpdate),
            )
            assertFalse(handle.sendPingResponse(3, byteArrayOf()))
            assertFalse(handle.finishControlStream())
            assertEquals(0, actor.hostInfoRequestCalls.get())

            actor.ready(admissionResponse())
            val pingToken = byteArrayOf(7, 6, 5)
            assertEquals(3L, handle.sendGetHostInfoRequest())
            assertEquals(3L, handle.sendGetDisplayListRequest())
            val startSessionRequest = startSessionRequest()
            val sessionReadyRequest = sessionReadyRequest()
            assertEquals(3L, handle.sendStartSessionRequest(startSessionRequest))
            assertEquals(3L, handle.sendSessionReadyRequest(sessionReadyRequest))
            assertEquals(3L, handle.requestIdr())
            assertEquals(3L, handle.requestFreshIdr())
            assertTrue(handle.confirmVideoRecovery(77))
            assertEquals(
                DirectDisplayInputSubmitResult.ACCEPTED,
                handle.sendDirectDisplayKey(keyUpdate),
            )
            assertEquals(
                DirectDisplayInputSubmitResult.ACCEPTED,
                handle.sendDirectDisplayPointer(scrollUpdate),
            )
            actor.touchSubmitResult.set(DirectDisplayInputSubmitResult.DROPPED)
            assertEquals(
                DirectDisplayInputSubmitResult.DROPPED,
                handle.sendDirectDisplayTouch(touchUpdate),
            )
            assertTrue(handle.sendPingResponse(2, pingToken))
            assertTrue(handle.finishControlStream())
            pingToken.fill(0)
            assertArrayEquals(byteArrayOf(7, 6, 5), actor.lastPingToken.get())
            assertEquals(1, actor.hostInfoRequestCalls.get())
            assertEquals(1, actor.displayCatalogRequestCalls.get())
            assertEquals(1, actor.startSessionRequestCalls.get())
            assertEquals(1, actor.sessionReadyRequestCalls.get())
            assertEquals(2, actor.requestIdrCalls.get())
            assertEquals(1, actor.confirmVideoRecoveryCalls.get())
            assertEquals(77L, actor.lastConfirmedRecoveryFrameId.get())
            assertEquals(1, actor.keySubmitCalls.get())
            assertEquals(keyUpdate, actor.lastKeyUpdate.get())
            assertEquals(1, actor.scrollSubmitCalls.get())
            assertEquals(scrollUpdate, actor.lastScrollUpdate.get())
            assertEquals(1, actor.touchSubmitCalls.get())
            assertEquals(touchUpdate, actor.lastTouchUpdate.get())
            assertSame(startSessionRequest, actor.lastStartSessionRequest.get())
            assertSame(sessionReadyRequest, actor.lastSessionReadyRequest.get())
            assertEquals(1, actor.pingResponseCalls.get())
            assertEquals(1, actor.finishCalls.get())

            actor.closed()
            assertEquals(StreamingSessionState.CLOSED, handle.snapshot.state)
            val replacement = startedHandle(runtime.startStreamingSession(request()))
            val replacementActor = factory.actors.last()
            replacementActor.ready(admissionResponse())
            assertNull(handle.sendGetHostInfoRequest())
            assertNull(handle.sendGetDisplayListRequest())
            assertNull(handle.sendStartSessionRequest(startSessionRequest()))
            assertNull(handle.sendSessionReadyRequest(sessionReadyRequest()))
            assertNull(handle.requestIdr())
            assertNull(handle.requestFreshIdr())
            assertFalse(handle.confirmVideoRecovery(2))
            assertEquals(
                DirectDisplayInputSubmitResult.NOT_READY,
                handle.sendDirectDisplayKey(keyUpdate),
            )
            assertEquals(
                DirectDisplayInputSubmitResult.NOT_READY,
                handle.sendDirectDisplayPointer(scrollUpdate),
            )
            assertEquals(
                DirectDisplayInputSubmitResult.NOT_READY,
                handle.sendDirectDisplayTouch(touchUpdate),
            )
            assertEquals(0, replacementActor.hostInfoRequestCalls.get())
            assertEquals(0, replacementActor.keySubmitCalls.get())
            assertEquals(0, replacementActor.scrollSubmitCalls.get())
            assertEquals(0, replacementActor.touchSubmitCalls.get())
            assertEquals(3L, replacement.sendGetHostInfoRequest())
            replacement.close()
        } finally {
            runtime.close()
        }
    }

    /**
     * Verifies SESSION_READY is rejected before the actor when its two-frame receive budget exceeds
     * the runtime hard ceiling, and an accepted session cannot later change that byte selection.
     */
    @Test
    fun sessionReadyVideoBudgetMustFitHardCeilingAndRemainImmutable() {
        val factory = FakeStreamingActorFactory()
        val runtime = runtime(MutableBindingLookup(testBinding()), factory)
        try {
            val handle = startedHandle(runtime.startStreamingSession(request()))
            val actor = factory.actors.single()
            actor.ready(admissionResponse())

            assertNull(
                handle.sendSessionReadyRequest(
                    sessionReadyRequest(VideoReceiveLimits.MAXIMUM_ACCESS_UNIT_BYTES),
                ),
            )
            assertEquals(0, actor.sessionReadyRequestCalls.get())

            assertEquals(
                3L,
                handle.sendSessionReadyRequest(
                    sessionReadyRequest(VideoReceiveLimits.MINIMUM_ACCESS_UNIT_BYTES),
                ),
            )
            assertNull(handle.sendSessionReadyRequest(sessionReadyRequest()))
            assertEquals(1, actor.sessionReadyRequestCalls.get())
        } finally {
            runtime.close()
        }
    }

    /**
     * Verifies the runtime mailbox adopts the exact SESSION_READY two-frame-plus-Control budget
     * instead of retaining the larger production hard ceiling.
     */
    @Test
    fun selectedSessionReadyCapShrinksRuntimeMailboxBudget() {
        val callbacks = ArrayDeque<Runnable>()
        val factory = FakeStreamingActorFactory()
        val runtime =
            runtime(
                MutableBindingLookup(testBinding()),
                factory,
                Executor { callbacks.addLast(it) },
            )
        try {
            val handle = startedHandle(runtime.startStreamingSession(request()))
            val actor = factory.actors.single()
            drain(callbacks)
            actor.ready(admissionResponse())
            drain(callbacks)
            assertEquals(
                3L,
                handle.sendSessionReadyRequest(
                    sessionReadyRequest(VideoReceiveLimits.MINIMUM_ACCESS_UNIT_BYTES),
                ),
            )

            actor.control(
                122,
                ByteArray(VideoReceiveLimits.CONTROL_CALLBACK_HEADROOM_BYTES),
                false,
            )
            actor.videoAccessUnit(
                ByteArray(VideoReceiveLimits.MINIMUM_ACCESS_UNIT_BYTES),
                true,
                41,
                7,
            )
            actor.videoAccessUnit(
                ByteArray(VideoReceiveLimits.MINIMUM_ACCESS_UNIT_BYTES),
                false,
                42,
                7,
            )
            actor.audioPcmBlock(
                ShortArray(OpusAudioReceiveLimits.PCM_VALUES_PER_BLOCK) { 4 },
                firstPcmSampleIndex = 0,
                recoveredPacketCount = 0,
                concealedPacketCount = 0,
            )
            actor.audioPcmBlock(
                ShortArray(OpusAudioReceiveLimits.PCM_VALUES_PER_BLOCK) { 5 },
                firstPcmSampleIndex =
                    OpusAudioReceiveLimits.BLOCK_SAMPLES_PER_CHANNEL.toLong(),
                recoveredPacketCount = 1,
                concealedPacketCount = 0,
            )
            assertEquals(0, actor.resourceLimitCloseCalls.get())

            actor.control(125, byteArrayOf(1), false)

            assertEquals(1, actor.resourceLimitCloseCalls.get())
            assertEquals(StreamingSessionState.FAILED, handle.snapshot.state)
            assertEquals(
                StreamingConnectionFailure.CALLBACK_MAILBOX_OVERFLOW,
                handle.snapshot.failure,
            )
            drain(callbacks)
        } finally {
            runtime.close()
            drain(callbacks)
        }
    }

    /**
     * Verifies actor-level graceful closure removes the reservation and emits a non-failure CLOSED
     * terminal snapshot after READY.
     */
    @Test
    fun gracefulActorClosePublishesClosedTerminalState() {
        val states = ArrayList<StreamingSessionSnapshot>()
        val factory = FakeStreamingActorFactory()
        val runtime = runtime(MutableBindingLookup(testBinding()), factory)
        try {
            val handle =
                startedHandle(
                    runtime.startStreamingSession(
                        request(),
                        stateListener(states),
                    ),
                )
            val actor = factory.actors.single()
            actor.ready(admissionResponse())

            actor.closed()

            assertEquals(StreamingSessionState.CLOSED, handle.snapshot.state)
            assertNull(handle.snapshot.failure)
            assertEquals(
                listOf(
                    StreamingSessionState.STARTING,
                    StreamingSessionState.READY,
                    StreamingSessionState.CLOSED,
                ),
                states.map { it.state },
            )
            assertEquals(0, actor.closeCalls.get())

            val replacement = startedHandle(runtime.startStreamingSession(request()))
            replacement.close()
        } finally {
            runtime.close()
        }
    }

    /**
     * Verifies graceful terminal publication clears blocked queued data and retains only the
     * bounded CLOSED state callback.
     */
    @Test
    fun gracefulCloseReplacesBlockedMailboxWithClosedTerminal() {
        val callbacks = ArrayDeque<Runnable>()
        val events = ArrayList<StreamingSessionEvent>()
        val factory = FakeStreamingActorFactory()
        val runtime =
            runtime(
                MutableBindingLookup(testBinding()),
                factory,
                Executor { callbacks.addLast(it) },
            )
        try {
            val handle =
                startedHandle(
                    runtime.startStreamingSession(request()) {
                        events.add(it)
                    },
                )
            val actor = factory.actors.single()
            actor.ready(admissionResponse())
            actor.control(122, byteArrayOf(9, 8, 7), false)

            actor.closed()

            assertEquals(StreamingSessionState.CLOSED, handle.snapshot.state)
            assertEquals(1, callbacks.size)
            drain(callbacks)
            assertEquals(1, events.size)
            val terminal = events.single() as StreamingSessionEvent.StateChanged
            assertEquals(StreamingSessionState.CLOSED, terminal.snapshot.state)
            assertNull(terminal.snapshot.failure)
        } finally {
            runtime.close()
            drain(callbacks)
        }
    }

    /**
     * Verifies a blocked callback executor cannot retain Control payloads beyond the byte budget
     * and that overflow replaces queued data with exactly one bounded FAILED callback.
     */
    @Test
    fun blockedCallbackExecutorByteOverflowFailsClosedOnce() {
        val callbacks = ArrayDeque<Runnable>()
        val events = ArrayList<StreamingSessionEvent>()
        val factory = FakeStreamingActorFactory()
        val runtime =
            runtime(
                MutableBindingLookup(testBinding()),
                factory,
                Executor { callbacks.addLast(it) },
                pendingCallbackEvents = 8,
                pendingControlBytes = 4,
            )
        try {
            val handle =
                startedHandle(
                    runtime.startStreamingSession(request()) {
                        events.add(it)
                    },
                )
            val actor = factory.actors.single()
            actor.ready(admissionResponse())
            actor.control(122, byteArrayOf(1, 2, 3), false)
            actor.control(125, byteArrayOf(4, 5), false)

            assertEquals(1, actor.closeCalls.get())
            assertEquals(1, actor.resourceLimitCloseCalls.get())
            assertEquals(StreamingSessionState.FAILED, handle.snapshot.state)
            assertEquals(
                StreamingConnectionFailure.CALLBACK_MAILBOX_OVERFLOW,
                handle.snapshot.failure,
            )
            assertEquals(1, callbacks.size)
            assertTrue(events.isEmpty())

            drain(callbacks)
            assertEquals(1, events.size)
            val terminal = events.single() as StreamingSessionEvent.StateChanged
            assertEquals(StreamingSessionState.FAILED, terminal.snapshot.state)
            assertEquals(
                StreamingConnectionFailure.CALLBACK_MAILBOX_OVERFLOW,
                terminal.snapshot.failure,
            )
        } finally {
            runtime.close()
            drain(callbacks)
        }
    }

    /**
     * Verifies one rejected non-terminal drain fails closed and a recovered executor receives the
     * sole terminal callback.
     */
    @Test
    fun callbackExecutorRejectsOnceThenDeliversSoleTerminal() {
        val executor = RejectingCallbackExecutor(1)
        val events = ArrayList<StreamingSessionEvent>()
        val factory = FakeStreamingActorFactory()
        val runtime =
            runtime(
                MutableBindingLookup(testBinding()),
                factory,
                executor,
            )
        try {
            assertEquals(
                StreamingSessionStartResult.FailedToStart,
                runtime.startStreamingSession(request()) {
                    events.add(it)
                },
            )

            val actor = factory.actors.single()
            assertEquals(0, actor.startCalls.get())
            assertEquals(1, actor.closeCalls.get())
            assertEquals(1, actor.resourceLimitCloseCalls.get())
            assertEquals(2, executor.executeCalls.get())
            assertEquals(1, executor.callbacks.size)
            assertTrue(events.isEmpty())

            drain(executor.callbacks)
            assertEquals(1, events.size)
            val terminal = events.single() as StreamingSessionEvent.StateChanged
            assertEquals(StreamingSessionState.FAILED, terminal.snapshot.state)
            assertEquals(
                StreamingConnectionFailure.CALLBACK_MAILBOX_OVERFLOW,
                terminal.snapshot.failure,
            )
        } finally {
            runtime.close()
            drain(executor.callbacks)
        }
    }

    /**
     * Verifies permanent executor rejection delivers the sole terminal synchronously after actor
     * resource-limit close instead of deleting it.
     */
    @Test
    fun callbackExecutorPermanentRejectionUsesTerminalFallbackOnce() {
        val executor = RejectingCallbackExecutor(Int.MAX_VALUE)
        val events = ArrayList<StreamingSessionEvent>()
        val callbackThread = AtomicReference<Thread?>()
        val callerThread = Thread.currentThread()
        val factory = FakeStreamingActorFactory()
        val runtime =
            runtime(
                MutableBindingLookup(testBinding()),
                factory,
                executor,
            )
        try {
            assertEquals(
                StreamingSessionStartResult.FailedToStart,
                runtime.startStreamingSession(request()) {
                    callbackThread.set(Thread.currentThread())
                    events.add(it)
                },
            )

            val actor = factory.actors.single()
            assertEquals(1, actor.closeCalls.get())
            assertEquals(1, actor.resourceLimitCloseCalls.get())
            assertEquals(2, executor.executeCalls.get())
            assertTrue(executor.callbacks.isEmpty())
            assertSame(callerThread, callbackThread.get())
            assertEquals(1, events.size)
            val terminal = events.single() as StreamingSessionEvent.StateChanged
            assertEquals(StreamingSessionState.FAILED, terminal.snapshot.state)
            assertEquals(
                StreamingConnectionFailure.CALLBACK_MAILBOX_OVERFLOW,
                terminal.snapshot.failure,
            )
        } finally {
            runtime.close()
        }
    }

    /**
     * Verifies a Handler-style false post result is exposed as executor rejection while main-thread
     * calls still execute inline without posting.
     */
    @Test
    fun mainThreadCallbackExecutorHonorsPostRejectionContract() {
        val postCalls = AtomicInteger()
        val inlineCalls = AtomicInteger()
        mainThreadCallbackExecutor(
            { true },
            {
                postCalls.incrementAndGet()
                false
            },
        ).execute {
            inlineCalls.incrementAndGet()
        }
        assertEquals(1, inlineCalls.get())
        assertEquals(0, postCalls.get())

        val rejected =
            mainThreadCallbackExecutor(
                { false },
                {
                    postCalls.incrementAndGet()
                    false
                },
            )
        assertThrows(RejectedExecutionException::class.java) {
            rejected.execute {
                inlineCalls.incrementAndGet()
            }
        }
        assertEquals(1, inlineCalls.get())
        assertEquals(1, postCalls.get())
    }

    /**
     * Verifies an undelivered Control event can overwrite its private retained payload before the
     * mailbox discards it.
     */
    @Test
    fun discardedControlEventZeroizesRetainedPayload() {
        val source = byteArrayOf(9, 8, 7, 6)
        val event =
            StreamingSessionEvent.ControlData(
                HOST_ID_TEXT,
                41,
                122,
                source,
                false,
            )
        source.fill(1)
        assertArrayEquals(byteArrayOf(9, 8, 7, 6), event.copyData())

        event.clearForDiscard()

        assertArrayEquals(ByteArray(4), event.copyData())
    }

    /**
     * Verifies concurrent actor publications can trigger the event-count bound only once, close
     * only the exact actor, and retain only one terminal callback.
     */
    @Test
    fun concurrentEventOverflowClosesExactActorAndPublishesOneFailure() {
        val callbacks = ArrayDeque<Runnable>()
        val events = ArrayList<StreamingSessionEvent>()
        val factory = FakeStreamingActorFactory()
        val runtime =
            runtime(
                MutableBindingLookup(testBinding()),
                factory,
                Executor { callbacks.addLast(it) },
                pendingCallbackEvents = 4,
                pendingControlBytes = 1_024,
            )
        val publishers = ArrayList<Thread>()
        try {
            val handle =
                startedHandle(
                    runtime.startStreamingSession(request()) {
                        events.add(it)
                    },
                )
            val actor = factory.actors.single()
            actor.ready(admissionResponse())
            repeat(16) { index ->
                publishers.add(
                    Thread {
                        actor.control(
                            122L + index,
                            byteArrayOf(index.toByte()),
                            false,
                        )
                    },
                )
            }
            publishers.forEach(Thread::start)
            publishers.forEach { it.join(5_000) }

            assertTrue(publishers.none(Thread::isAlive))
            assertEquals(1, actor.closeCalls.get())
            assertEquals(1, actor.resourceLimitCloseCalls.get())
            assertEquals(StreamingSessionState.FAILED, handle.snapshot.state)
            assertEquals(
                StreamingConnectionFailure.CALLBACK_MAILBOX_OVERFLOW,
                handle.snapshot.failure,
            )
            assertEquals(1, callbacks.size)

            drain(callbacks)
            assertEquals(1, events.size)
            val terminal = events.single() as StreamingSessionEvent.StateChanged
            assertEquals(StreamingSessionState.FAILED, terminal.snapshot.state)
            assertEquals(
                StreamingConnectionFailure.CALLBACK_MAILBOX_OVERFLOW,
                terminal.snapshot.failure,
            )
        } finally {
            publishers.forEach { it.join(5_000) }
            runtime.close()
            drain(callbacks)
        }
    }

    /**
     * Verifies RESOURCE_LIMIT close runs after both runtime and mailbox locks are released.
     *
     * <p>The fake close boundary waits for another thread to drain the original terminal mailbox
     * and start then close a replacement session. Either retained lock would prevent completion.
     */
    @Test
    fun resourceLimitCloseRunsOutsideRuntimeAndMailboxLocks() {
        val callbacks = ArrayDeque<Runnable>()
        val events = ArrayList<StreamingSessionEvent>()
        val factory = FakeStreamingActorFactory()
        val runtime =
            runtime(
                MutableBindingLookup(testBinding()),
                factory,
                Executor { callbacks.addLast(it) },
                pendingCallbackEvents = 2,
                pendingControlBytes = 16,
            )
        val boundaryUnlocked = AtomicBoolean(false)
        val probeSucceeded = AtomicBoolean(false)
        val probeThread = AtomicReference<Thread?>()
        try {
            val handle =
                startedHandle(
                    runtime.startStreamingSession(request()) {
                        events.add(it)
                    },
                )
            val actor = factory.actors.single()
            actor.resourceLimitCloseAction = {
                val queuedDrain = callbacks.removeFirst()
                val completed = CountDownLatch(1)
                val probe =
                    Thread {
                        queuedDrain.run()
                        val replacement =
                            runtime.startStreamingSession(request("lock-probe.local"))
                        if (replacement is StreamingSessionStartResult.Started) {
                            replacement.handle.close()
                            probeSucceeded.set(true)
                        }
                        completed.countDown()
                    }
                probeThread.set(probe)
                probe.start()
                boundaryUnlocked.set(completed.await(5, TimeUnit.SECONDS))
            }

            actor.ready(admissionResponse())
            actor.control(122, byteArrayOf(1), false)

            probeThread.get()?.join(5_000)
            assertTrue(boundaryUnlocked.get())
            assertTrue(probeSucceeded.get())
            assertEquals(1, actor.resourceLimitCloseCalls.get())
            assertEquals(1, actor.closeCalls.get())
            assertEquals(StreamingSessionState.FAILED, handle.snapshot.state)
            assertEquals(1, events.size)
            assertEquals(
                StreamingSessionState.FAILED,
                (events.single() as StreamingSessionEvent.StateChanged).snapshot.state,
            )
        } finally {
            probeThread.get()?.join(5_000)
            runtime.close()
            drain(callbacks)
        }
    }

    /**
     * Verifies delivered callbacks release both mailbox budgets before later full-sized payloads
     * are admitted.
     */
    @Test
    fun deliveredCallbacksReleaseEventAndPayloadCapacity() {
        val callbacks = ArrayDeque<Runnable>()
        val events = ArrayList<StreamingSessionEvent>()
        val factory = FakeStreamingActorFactory()
        val runtime =
            runtime(
                MutableBindingLookup(testBinding()),
                factory,
                Executor { callbacks.addLast(it) },
                pendingCallbackEvents = 2,
                pendingControlBytes = 3,
            )
        try {
            val handle =
                startedHandle(
                    runtime.startStreamingSession(request()) {
                        events.add(it)
                    },
                )
            val actor = factory.actors.single()
            drain(callbacks)
            actor.ready(admissionResponse())
            drain(callbacks)

            actor.control(122, byteArrayOf(1, 2, 3), false)
            drain(callbacks)
            actor.control(125, byteArrayOf(4, 5, 6), false)
            drain(callbacks)

            assertEquals(0, actor.closeCalls.get())
            assertEquals(StreamingSessionState.READY, handle.snapshot.state)
            assertEquals(
                listOf(
                    StreamingSessionEvent.StateChanged::class.java,
                    StreamingSessionEvent.StateChanged::class.java,
                    StreamingSessionEvent.ControlData::class.java,
                    StreamingSessionEvent.ControlData::class.java,
                ),
                events.map { it.javaClass },
            )
        } finally {
            runtime.close()
            drain(callbacks)
        }
    }

    /**
     * Verifies the production byte budget admits two Video frames, two Audio blocks, and one
     * maximum Control callback, then releases immutable charges after consumer ownership transfer.
     */
    @Test
    fun twoMaximumMediaWindowsAndControlCanBeDeliveredAndBudgetReused() {
        val callbacks = ArrayDeque<Runnable>()
        val events = ArrayList<StreamingSessionEvent>()
        val consumedVideoFrames = AtomicInteger()
        val consumedAudioBlocks = AtomicInteger()
        val factory = FakeStreamingActorFactory()
        val runtime =
            runtime(
                MutableBindingLookup(testBinding()),
                factory,
                Executor { callbacks.addLast(it) },
            )
        try {
            val handle =
                startedHandle(
                    runtime.startStreamingSession(request()) { event ->
                        events.add(event)
                        if (event is StreamingSessionEvent.VideoAccessUnit) {
                            val owned = event.takeAccessUnit()
                            owned.fill(0)
                            consumedVideoFrames.incrementAndGet()
                        } else if (event is StreamingSessionEvent.AudioPcmBlock) {
                            val owned = event.takeInterleavedPcm()
                            owned.fill(0)
                            consumedAudioBlocks.incrementAndGet()
                        }
                    },
                )
            val actor = factory.actors.single()
            drain(callbacks)
            actor.ready(admissionResponse())
            drain(callbacks)
            assertEquals(3L, handle.sendSessionReadyRequest(sessionReadyRequest()))

            fun emitMaximumBurst(firstFrameId: Long) {
                val control =
                    ByteArray(VideoReceiveLimits.CONTROL_CALLBACK_HEADROOM_BYTES) { 1 }
                val first =
                    ByteArray(VideoReceiveLimits.DEFAULT_ACCESS_UNIT_BYTES) { 2 }
                val second =
                    ByteArray(VideoReceiveLimits.DEFAULT_ACCESS_UNIT_BYTES) { 3 }
                val firstAudio =
                    ShortArray(OpusAudioReceiveLimits.PCM_VALUES_PER_BLOCK) { 4 }
                val secondAudio =
                    ShortArray(OpusAudioReceiveLimits.PCM_VALUES_PER_BLOCK) { 5 }
                actor.control(122, control, false)
                actor.videoAccessUnit(first, true, firstFrameId, 7)
                actor.videoAccessUnit(second, false, firstFrameId + 1, 7)
                actor.audioPcmBlock(
                    firstAudio,
                    firstPcmSampleIndex =
                        firstFrameId * OpusAudioReceiveLimits.BLOCK_SAMPLES_PER_CHANNEL,
                    recoveredPacketCount = 0,
                    concealedPacketCount = 0,
                )
                actor.audioPcmBlock(
                    secondAudio,
                    firstPcmSampleIndex =
                        (firstFrameId + 1) *
                            OpusAudioReceiveLimits.BLOCK_SAMPLES_PER_CHANNEL,
                    recoveredPacketCount = 1,
                    concealedPacketCount = 0,
                )
                assertEquals(1, callbacks.size)
                drain(callbacks)
                assertArrayEquals(ByteArray(first.size), first)
                assertArrayEquals(ByteArray(second.size), second)
                assertArrayEquals(ShortArray(firstAudio.size), firstAudio)
                assertArrayEquals(ShortArray(secondAudio.size), secondAudio)
            }

            emitMaximumBurst(41)
            emitMaximumBurst(43)

            assertEquals(4, consumedVideoFrames.get())
            assertEquals(4, consumedAudioBlocks.get())
            assertEquals(0, actor.closeCalls.get())
            assertEquals(StreamingSessionState.READY, handle.snapshot.state)
        } finally {
            runtime.close()
            drain(callbacks)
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
                    runtime.startStreamingSession(request(), stateListener(states)),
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
                    runtime.startStreamingSession(request(), stateListener(states)),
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
                runtime.startStreamingSession(request(), stateListener(states)),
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
                runtime.startStreamingSession(request(), stateListener(states)),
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
            earlyAdmissionPolicy: StreamingEarlyAdmissionPolicy,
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
                    earlyAdmissionPolicy,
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
        val earlyAdmissionPolicy: StreamingEarlyAdmissionPolicy,
        private val listener: StreamingConnectionListener,
        private val startResult: AtomicBoolean,
        private val failDuringStart: AtomicBoolean,
    ) : StreamingSessionActor {
        val startCalls = AtomicInteger()
        val closeCalls = AtomicInteger()
        val resourceLimitCloseCalls = AtomicInteger()
        val hostInfoRequestCalls = AtomicInteger()
        val displayCatalogRequestCalls = AtomicInteger()
        val startSessionRequestCalls = AtomicInteger()
        val sessionReadyRequestCalls = AtomicInteger()
        val replacementPrepareCalls = AtomicInteger()
        val replacementCommitCalls = AtomicInteger()
        val replacementCancelCalls = AtomicInteger()
        val requestIdrCalls = AtomicInteger()
        val confirmVideoRecoveryCalls = AtomicInteger()
        val keySubmitCalls = AtomicInteger()
        val scrollSubmitCalls = AtomicInteger()
        val touchSubmitCalls = AtomicInteger()
        val pingResponseCalls = AtomicInteger()
        val finishCalls = AtomicInteger()
        val lastStartSessionRequest = AtomicReference<StartSessionRequest?>()
        val lastSessionReadyRequest = AtomicReference<SessionReadyRequest?>()
        val lastReplacementStartRequest = AtomicReference<StartSessionRequest?>()
        val lastReplacementReadyRequest = AtomicReference<SessionReadyRequest?>()
        val lastConfirmedRecoveryFrameId = AtomicLong()
        val lastKeyUpdate = AtomicReference<DirectDisplayKeyUpdate?>()
        val lastScrollUpdate = AtomicReference<DirectDisplayPointerUpdate?>()
        val lastTouchUpdate = AtomicReference<DirectDisplayTouchUpdate?>()
        val lastPingToken = AtomicReference<ByteArray?>()
        val requestResult = AtomicReference<Long?>(3L)
        val keySubmitResult =
            AtomicReference(DirectDisplayInputSubmitResult.ACCEPTED)
        val scrollSubmitResult =
            AtomicReference(DirectDisplayInputSubmitResult.ACCEPTED)
        val touchSubmitResult =
            AtomicReference(DirectDisplayInputSubmitResult.ACCEPTED)
        val pingResult = AtomicBoolean(true)
        val finishResult = AtomicBoolean(true)

        @Volatile
        var resourceLimitCloseAction: (() -> Unit)? = null

        override fun start(): Boolean {
            startCalls.incrementAndGet()
            if (failDuringStart.get()) {
                fail(StreamingConnectionFailure.PROTOCOL_FAILED)
            }
            return startResult.get()
        }

        override fun sendGetHostInfoRequest(): Long? {
            hostInfoRequestCalls.incrementAndGet()
            return requestResult.get()
        }

        override fun sendGetDisplayListRequest(): Long? {
            displayCatalogRequestCalls.incrementAndGet()
            return requestResult.get()
        }

        override fun sendStartSessionRequest(request: StartSessionRequest): Long? {
            startSessionRequestCalls.incrementAndGet()
            lastStartSessionRequest.set(request)
            return requestResult.get()
        }

        override fun sendSessionReadyRequest(request: SessionReadyRequest): Long? {
            sessionReadyRequestCalls.incrementAndGet()
            lastSessionReadyRequest.set(request)
            return requestResult.get()
        }

        override fun prepareSessionReplacement(successor: StartSessionRequest): Long? {
            replacementPrepareCalls.incrementAndGet()
            lastReplacementStartRequest.set(successor)
            return requestResult.get()
        }

        override fun commitSessionReplacement(successor: SessionReadyRequest): Long? {
            replacementCommitCalls.incrementAndGet()
            lastReplacementReadyRequest.set(successor)
            return requestResult.get()
        }

        override fun cancelSessionReplacement(): Long? {
            replacementCancelCalls.incrementAndGet()
            return requestResult.get()
        }

        override fun requestIdr(): Long? {
            requestIdrCalls.incrementAndGet()
            return requestResult.get()
        }

        override fun requestFreshIdr(): Long? {
            requestIdrCalls.incrementAndGet()
            return requestResult.get()
        }

        override fun confirmVideoRecovery(frameId: Long): Boolean {
            confirmVideoRecoveryCalls.incrementAndGet()
            lastConfirmedRecoveryFrameId.set(frameId)
            return true
        }

        override fun sendDirectDisplayKey(update: DirectDisplayKeyUpdate): DirectDisplayInputSubmitResult {
            keySubmitCalls.incrementAndGet()
            lastKeyUpdate.set(update)
            return keySubmitResult.get()
        }

        override fun sendDirectDisplayPointer(update: DirectDisplayPointerUpdate): DirectDisplayInputSubmitResult {
            scrollSubmitCalls.incrementAndGet()
            lastScrollUpdate.set(update)
            return scrollSubmitResult.get()
        }

        override fun sendDirectDisplayTouch(update: DirectDisplayTouchUpdate): DirectDisplayInputSubmitResult {
            touchSubmitCalls.incrementAndGet()
            lastTouchUpdate.set(update)
            return touchSubmitResult.get()
        }

        override fun sendPingResponse(
            correlationId: Long,
            token: ByteArray,
        ): Boolean {
            pingResponseCalls.incrementAndGet()
            lastPingToken.set(token.clone())
            return pingResult.get()
        }

        override fun finishControlStream(): Boolean {
            finishCalls.incrementAndGet()
            return finishResult.get()
        }

        override fun close() {
            closeCalls.incrementAndGet()
        }

        override fun closeForResourceLimit() {
            resourceLimitCloseCalls.incrementAndGet()
            closeCalls.incrementAndGet()
            resourceLimitCloseAction?.invoke()
        }

        fun ready(
            response: StreamingAdmissionResponse,
            negotiatedCapabilityBits: Long = response.capabilityBits,
        ) {
            listener.onEvent(
                StreamingConnectionEvent.Ready(
                    41,
                    response,
                    negotiatedCapabilityBits,
                    StreamingRouteCoordinates(routeHost, port),
                ),
            )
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

        fun control(
            offset: Long,
            data: ByteArray,
            fin: Boolean,
        ) {
            listener.onEvent(
                StreamingConnectionEvent.ControlData(
                    41,
                    offset,
                    data,
                    fin,
                ),
            )
        }

        fun closed() {
            listener.onEvent(StreamingConnectionEvent.Closed(41))
        }

        fun hostInfo(
            response: HostInfoResponse,
            generation: Long = 41,
        ) {
            listener.onEvent(StreamingConnectionEvent.HostInfoUpdated(generation, response))
        }

        fun hostPing(
            correlationId: Long,
            token: ByteArray,
        ) {
            listener.onEvent(
                StreamingConnectionEvent.HostPingRequest(
                    41,
                    correlationId,
                    token,
                ),
            )
        }

        fun displayCatalog(
            snapshot: DisplayCatalogSnapshot,
            generation: Long = 41,
        ) {
            listener.onEvent(
                StreamingConnectionEvent.DisplayCatalogReceived(
                    generation,
                    snapshot,
                ),
            )
        }

        fun displayCatalogFailure(
            correlationId: Long,
            status: ProtocolV1FailureStatus,
            generation: Long = 41,
        ) {
            listener.onEvent(
                StreamingConnectionEvent.DisplayCatalogRequestFailed(
                    generation,
                    correlationId,
                    status,
                ),
            )
        }

        fun startSessionSucceeded(
            request: StartSessionRequest,
            response: StartSessionResponse,
            generation: Long = 41,
        ) {
            listener.onEvent(
                StreamingConnectionEvent.StartSessionSucceeded(
                    generation,
                    request,
                    response,
                ),
            )
        }

        fun startSessionFailure(
            request: StartSessionRequest,
            correlationId: Long,
            status: ProtocolV1FailureStatus,
            generation: Long = 41,
        ) {
            listener.onEvent(
                StreamingConnectionEvent.StartSessionRequestFailed(
                    generation,
                    request,
                    correlationId,
                    status,
                ),
            )
        }

        fun sessionReadySucceeded(
            request: SessionReadyRequest,
            correlationId: Long,
            generation: Long = 41,
        ) {
            listener.onEvent(
                StreamingConnectionEvent.SessionReadySucceeded(
                    generation,
                    request,
                    correlationId,
                ),
            )
        }

        fun sessionReadyFailure(
            request: SessionReadyRequest,
            correlationId: Long,
            status: ProtocolV1FailureStatus,
            generation: Long = 41,
        ) {
            listener.onEvent(
                StreamingConnectionEvent.SessionReadyRequestFailed(
                    generation,
                    request,
                    correlationId,
                    status,
                ),
            )
        }

        fun replacementPrepared(
            request: StartSessionRequest,
            response: PrepareSessionReplacementResponse,
        ) {
            listener.onEvent(
                StreamingConnectionEvent.SessionReplacementPrepared(
                    41,
                    request,
                    response,
                ),
            )
        }

        fun replacementCommitted(
            predecessor: StartSessionResponse,
            preparation: PrepareSessionReplacementResponse,
            request: SessionReadyRequest,
            correlationId: Long,
            directInputReady: Boolean,
        ) {
            listener.onEvent(
                StreamingConnectionEvent.SessionReplacementCommitted(
                    41,
                    predecessor,
                    preparation,
                    request,
                    correlationId,
                    directInputReady,
                ),
            )
        }

        fun replacementInputReady(sessionWireId: Long) {
            listener.onEvent(
                StreamingConnectionEvent.SessionReplacementInputReady(
                    41,
                    sessionWireId,
                ),
            )
        }

        fun requestIdrSucceeded(
            request: RequestIdrRequest,
            response: RequestIdrResponse,
            generation: Long = 41,
        ) {
            listener.onEvent(
                StreamingConnectionEvent.RequestIdrSucceeded(
                    generation,
                    request,
                    response,
                ),
            )
        }

        fun requestIdrFailure(
            request: RequestIdrRequest,
            correlationId: Long,
            status: ProtocolV1FailureStatus,
            generation: Long = 41,
        ) {
            listener.onEvent(
                StreamingConnectionEvent.RequestIdrRequestFailed(
                    generation,
                    request,
                    correlationId,
                    status,
                ),
            )
        }

        fun videoAccessUnit(
            accessUnit: ByteArray,
            keyFrame: Boolean,
            frameId: Long,
            codecConfigurationGeneration: Long,
        ) {
            val event =
                StreamingConnectionEvent.VideoAccessUnit(
                    41,
                    accessUnit,
                    keyFrame,
                    frameId,
                    codecConfigurationGeneration,
                )
            try {
                listener.onEvent(event)
            } finally {
                event.clearForDiscard()
            }
        }

        fun audioPcmBlock(
            interleavedPcm: ShortArray,
            firstPcmSampleIndex: Long,
            recoveredPacketCount: Int,
            concealedPacketCount: Int,
        ) {
            val event =
                StreamingConnectionEvent.AudioPcmBlock(
                    41,
                    interleavedPcm,
                    firstPcmSampleIndex,
                    recoveredPacketCount,
                    concealedPacketCount,
                )
            try {
                listener.onEvent(event)
            } finally {
                event.clearForDiscard()
            }
        }
    }

    private class RejectingCallbackExecutor(
        private var rejectionsRemaining: Int,
    ) : Executor {
        val callbacks = ArrayDeque<Runnable>()
        val executeCalls = AtomicInteger()

        override fun execute(command: Runnable) {
            executeCalls.incrementAndGet()
            if (rejectionsRemaining > 0) {
                rejectionsRemaining -= 1
                throw RejectedExecutionException("rejected for test")
            }
            callbacks.addLast(command)
        }
    }

    private companion object {
        val HOST_ID = ByteArray(16) { (it + 1).toByte() }
        val HOST_IDENTITY = ByteArray(32) { (it + 33).toByte() }
        const val HOST_ID_TEXT = "01020304-0506-0708-090a-0b0c0d0e0f10"

        fun runtime(
            lookup: HostSecurityBindingLookup,
            factory: StreamingSessionActorFactory,
            callbackExecutor: Executor = Executor { it.run() },
            routeDirectory: PairedHostRouteDirectory? = null,
            routeRaceScheduler: RouteRaceScheduler =
                RouteRaceScheduler { _, command ->
                    command()
                    java.io.Closeable {}
                },
            wallClockEpochMillis: () -> Long = System::currentTimeMillis,
            pendingCallbackEvents: Int =
                StreamingSessionRuntime.DEFAULT_MAXIMUM_PENDING_CALLBACK_EVENTS,
            pendingControlBytes: Int =
                StreamingSessionRuntime.DEFAULT_MAXIMUM_PENDING_CONTROL_BYTES,
        ): QuicSecurityRuntime =
            QuicSecurityRuntime.forTest(
                actorFactory =
                    PairingSessionActorFactory {
                        _,
                        _,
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
                pairedHostRouteDirectory = routeDirectory,
                routeRaceScheduler = routeRaceScheduler,
                wallClockEpochMillis = wallClockEpochMillis,
                maximumStreamingCallbackEvents = pendingCallbackEvents,
                maximumStreamingControlBytes = pendingControlBytes,
            )

        fun request(routeHost: String = "sunshine.local"): StreamingSessionRequest =
            StreamingSessionRequest(
                HOST_ID,
                routeHost,
                47989,
                0x7f,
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

        fun pairedRoute(
            routeId: Long,
            routeHost: String,
            port: Int,
            priority: Int,
            enabled: Boolean = true,
            coordinateGeneration: Long = 1,
        ): PairedHostRoute =
            PairedHostRoute(
                HOST_ID,
                routeId,
                routeHost,
                port,
                enabled,
                priority,
                null,
                HostRouteSource.MANUAL,
                null,
                coordinateGeneration = coordinateGeneration,
            )

        fun admissionResponse(): StreamingAdmissionResponse =
            StreamingAdmissionResponse(
                0x7f,
                HOST_ID,
                65_536,
                16_777_216,
            )

        fun hostInfoResponse(): HostInfoResponse =
            HostInfoResponse(
                3,
                HOST_ID,
                "Sunshine test".toByteArray(),
                "2026.7.30".toByteArray(),
                47989,
                0x7f,
                8,
                5,
                0x7f,
                2,
                HostSecurityBinding.VISIBILITY_SHARED,
            )

        fun displayTarget(): QuicDisplayTarget =
            QuicDisplayTarget(
                ByteArray(16).also { it[0] = 1 },
                "Desktop".toByteArray(),
                1920,
                1080,
                60,
                1,
                0,
                0,
                QuicDisplayTarget.FLAG_PRIMARY or
                    QuicDisplayTarget.FLAG_METADATA_KNOWN,
            )

        fun startSessionRequest(displaySeed: Int = 1): StartSessionRequest =
            StartSessionRequest(
                ByteArray(16) { (it + displaySeed).toByte() },
                7,
                1_920,
                1_080,
                60,
                1,
                20_000,
                listOf(QuicVideoCodec.H264),
                QuicVideoDynamicRange.SDR,
                QuicVideoChroma.YUV420,
            )

        fun startSessionResponse(
            correlationId: Long = 3,
            sessionSeed: Int = 33,
            sessionWireId: Long = 0x0102_0304,
        ): StartSessionResponse =
            StartSessionResponse(
                correlationId,
                ByteArray(16) { (it + sessionSeed).toByte() },
                sessionWireId,
                1,
                1_200,
                1_152,
                AcceptedVideoConfiguration(
                    QuicVideoCodec.H264,
                    100,
                    8,
                    QuicVideoChroma.YUV420,
                    QuicVideoDynamicRange.SDR,
                    1_920,
                    1_080,
                    60,
                    1,
                    20_000,
                    0,
                    1,
                    0,
                    0,
                ),
            )

        fun sessionReadyRequest(
            maximumVideoAccessUnitBytes: Int =
                VideoReceiveLimits.DEFAULT_ACCESS_UNIT_BYTES,
        ): SessionReadyRequest {
            val response = startSessionResponse()
            return SessionReadyRequest(
                response.copySessionId(),
                response.sessionWireId,
                response.mediaEpoch,
                1_000,
                960,
                maximumVideoAccessUnitBytes,
            )
        }

        fun replacementPreparation(): PrepareSessionReplacementResponse =
            PrepareSessionReplacementResponse(
                correlationId = 5,
                replacementId = ByteArray(16) { (it + 97).toByte() },
                successor =
                    startSessionResponse(
                        correlationId = 5,
                        sessionSeed = 65,
                        sessionWireId = 0x0506_0708,
                    ),
                commitLifetimeMillis = 15_000,
            )

        fun replacementReadyRequest(
            preparation: PrepareSessionReplacementResponse,
            maximumVideoAccessUnitBytes: Int =
                VideoReceiveLimits.DEFAULT_ACCESS_UNIT_BYTES,
        ): SessionReadyRequest =
            SessionReadyRequest(
                preparation.successor.copySessionId(),
                preparation.successor.sessionWireId,
                preparation.successor.mediaEpoch,
                1_000,
                960,
                maximumVideoAccessUnitBytes,
            )

        fun startedHandle(result: StreamingSessionStartResult): StreamingSessionHandle {
            assertTrue(result is StreamingSessionStartResult.Started)
            return (result as StreamingSessionStartResult.Started).handle
        }

        fun stateListener(states: MutableList<StreamingSessionSnapshot>): StreamingSessionListener =
            StreamingSessionListener { event ->
                if (event is StreamingSessionEvent.StateChanged) {
                    states.add(event.snapshot)
                }
            }

        fun drain(callbacks: ArrayDeque<Runnable>) {
            while (callbacks.isNotEmpty()) {
                callbacks.removeFirst().run()
            }
        }
    }
}
