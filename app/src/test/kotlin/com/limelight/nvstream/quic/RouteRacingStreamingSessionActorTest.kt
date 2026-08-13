package com.limelight.nvstream.quic

import com.limelight.nvstream.quic.input.DirectDisplayInputSubmitResult
import com.limelight.nvstream.quic.input.DirectDisplayKeyUpdate
import com.limelight.nvstream.quic.input.DirectDisplayPointerUpdate
import com.limelight.nvstream.quic.input.DirectDisplayTouchContact
import com.limelight.nvstream.quic.input.DirectDisplayTouchPhase
import com.limelight.nvstream.quic.input.DirectDisplayTouchUpdate
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.Closeable
import java.nio.charset.StandardCharsets
import java.util.ArrayDeque
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Exercises bounded authenticated Route racing independently from UI and Android storage.
 */
class RouteRacingStreamingSessionActorTest {
    /**
     * Verifies invalid Route Sets fail before any candidate, timer, or retained request owner exists.
     */
    @Test
    fun invalidRouteSetFailsBeforeAnyAttemptOrTimer() {
        val scheduler = FakeScheduler()
        val factory = FakeActorFactory()
        val duplicate = listOf(route(1, priority = 0), route(1, priority = 1))
        val duplicateReadySequence =
            listOf(
                route(1, priority = 0, lastReadyAt = 100, readySequence = 7),
                route(2, priority = 1, lastReadyAt = 200, readySequence = 7),
            )

        assertThrows(IllegalArgumentException::class.java) {
            actor(duplicate, factory, scheduler)
        }
        assertThrows(IllegalArgumentException::class.java) {
            actor(duplicateReadySequence, factory, scheduler)
        }

        assertTrue(factory.actors.isEmpty())
        assertTrue(factory.policies.isEmpty())
        assertTrue(scheduler.tasks.isEmpty())
    }

    /**
     * Verifies the preferred attempt starts now and exactly one fallback starts at 150 ms.
     */
    @Test
    fun staggersSecondAttemptAndCapsConcurrencyAtTwo() {
        val scheduler = FakeScheduler()
        val factory = FakeActorFactory()
        val actor = actor(routes(4), factory, scheduler)

        assertTrue(actor.start())
        assertEquals(listOf("route-1.example"), factory.actors.map { it.routeHost })
        assertEquals(listOf(StreamingEarlyAdmissionPolicy.ALLOW), factory.policies)
        assertEquals(150L, scheduler.tasks.single().delayMillis)

        scheduler.runNext()

        assertEquals(
            listOf("route-1.example", "route-2.example"),
            factory.actors.map { it.routeHost },
        )
        assertEquals(
            listOf(
                StreamingEarlyAdmissionPolicy.ALLOW,
                StreamingEarlyAdmissionPolicy.REQUIRE_ONE_RTT,
            ),
            factory.policies,
        )
        assertEquals(2, factory.maximumActiveActors)
        assertEquals(2, factory.activeActors)
    }

    /**
     * Verifies an open slot is refilled immediately after failure without a third concurrent actor.
     */
    @Test
    fun failuresBackfillOpenSlotsWithoutExceedingTwo() {
        val scheduler = FakeScheduler()
        val factory = FakeActorFactory()
        val actor = actor(routes(5), factory, scheduler)
        assertTrue(actor.start())
        scheduler.runNext()
        assertEquals(2, factory.activeActors)

        factory.actors[0].fail(StreamingConnectionFailure.TRANSPORT_CLOSED)
        assertEquals(3, factory.actors.size)
        assertEquals(2, factory.activeActors)
        factory.actors[1].closeNormally()
        assertEquals(4, factory.actors.size)
        assertEquals(2, factory.activeActors)

        assertEquals(2, factory.maximumActiveActors)
        assertTrue(factory.policies.drop(1).all { it == StreamingEarlyAdmissionPolicy.REQUIRE_ONE_RTT })
    }

    /**
     * Verifies failure before the stagger backfills immediately without rearming the timer or
     * transferring preferred-only Early Admission authority.
     */
    @Test
    fun preStaggerFailureBackfillsOnceWithoutTransferringEarlyAdmission() {
        val scheduler = FakeScheduler()
        val factory = FakeActorFactory()
        val actor = actor(routes(3), factory, scheduler)
        assertTrue(actor.start())
        assertEquals(1, scheduler.tasks.size)

        factory.actors.single().fail(StreamingConnectionFailure.START_FAILED)

        assertEquals(2, factory.actors.size)
        assertEquals(1, scheduler.tasks.size)
        assertEquals(
            StreamingEarlyAdmissionPolicy.REQUIRE_ONE_RTT,
            factory.policies[1],
        )
        scheduler.runNext()
        assertEquals(3, factory.actors.size)
        assertEquals(2, factory.maximumActiveActors)
    }

    /**
     * Verifies a fatal fallback-construction failure terminates the complete Host race, releases
     * its active attempt through one terminal event, and is rethrown without further backfill.
     */
    @Test
    fun fatalFallbackConstructionTerminatesRaceAndPropagates() {
        val scheduler = FakeScheduler()
        val delegate = FakeActorFactory()
        val createCalls = AtomicInteger()
        val fatal = TestVirtualMachineError()
        val events = ArrayList<StreamingConnectionEvent>()
        val factory =
            StreamingSessionActorFactory {
                routeHost,
                port,
                binding,
                capabilityBits,
                softwareVersionUtf8,
                earlyAdmissionPolicy,
                listener,
                ->
                if (createCalls.incrementAndGet() == 2) {
                    throw fatal
                }
                delegate.create(
                    routeHost,
                    port,
                    binding,
                    capabilityBits,
                    softwareVersionUtf8,
                    earlyAdmissionPolicy,
                    listener,
                )
            }
        val actor = actor(routes(3), factory, scheduler, listener = events::add)
        assertTrue(actor.start())

        val propagated =
            assertThrows(TestVirtualMachineError::class.java) {
                scheduler.runNext()
            }

        assertSame(fatal, propagated)
        assertEquals(2, createCalls.get())
        assertEquals(
            1,
            delegate.actors
                .single()
                .closeCalls
                .get(),
        )
        val terminal = events.single() as StreamingConnectionEvent.Failed
        assertEquals(StreamingConnectionFailure.START_FAILED, terminal.reason)
        assertSame(fatal, terminal.cause)
        delegate.actors.single().fail(StreamingConnectionFailure.TRANSPORT_CLOSED)
        assertEquals(2, createCalls.get())
        assertFalse(actor.start())
    }

    /**
     * Verifies a fatal fallback-start failure closes every registered attempt, publishes terminal
     * ownership, and cannot be hidden inside the scheduler's future.
     */
    @Test
    fun fatalFallbackStartTerminatesRaceAndPropagates() {
        val scheduler = FakeScheduler()
        val factory = FakeActorFactory()
        val fatal = TestVirtualMachineError()
        val events = ArrayList<StreamingConnectionEvent>()
        val actor = actor(routes(3), factory, scheduler, listener = events::add)
        assertTrue(actor.start())
        factory.startFailure = fatal

        val propagated =
            assertThrows(TestVirtualMachineError::class.java) {
                scheduler.runNext()
            }

        assertSame(fatal, propagated)
        assertEquals(2, factory.actors.size)
        assertTrue(factory.actors.all { it.closeCalls.get() == 1 })
        assertEquals(0, factory.activeActors)
        val terminal = events.single() as StreamingConnectionEvent.Failed
        assertEquals(StreamingConnectionFailure.START_FAILED, terminal.reason)
        assertSame(fatal, terminal.cause)
        factory.actors.first().fail(StreamingConnectionFailure.TRANSPORT_CLOSED)
        assertEquals(2, factory.actors.size)
        assertFalse(actor.start())
        assertNull(actor.sendGetHostInfoRequest())
    }

    /**
     * Verifies Host-local READY sequence, not a rolled-back wall clock, selects only the preferred
     * position and preserves durable priority for the remaining enabled Routes.
     */
    @Test
    fun recentReadyRouteMovesFirstWhileRemainingOrderIsStable() {
        val scheduler = FakeScheduler()
        val factory = FakeActorFactory()
        val candidates =
            listOf(
                route(1, priority = 0, lastReadyAt = null),
                route(2, priority = 1, lastReadyAt = 900, readySequence = 2),
                route(3, priority = 2, lastReadyAt = 100, readySequence = 3),
                route(4, priority = 3, lastReadyAt = null, enabled = false),
            )
        val actor = actor(candidates, factory, scheduler)

        assertTrue(actor.start())
        assertEquals("route-3.example", factory.actors.single().routeHost)
        scheduler.runNext()
        assertEquals("route-1.example", factory.actors[1].routeHost)
        factory.actors[0].fail(StreamingConnectionFailure.TRANSPORT_CLOSED)
        assertEquals("route-2.example", factory.actors[2].routeHost)
        assertFalse(factory.actors.any { it.routeHost == "route-4.example" })
    }

    /**
     * Verifies the first authenticated READY pins every later API and closes all loser attempts.
     */
    @Test
    fun firstReadyPinsWinnerAndLateLoserCallbacksCannotPolluteIt() {
        val scheduler = FakeScheduler()
        val factory = FakeActorFactory()
        val events = ArrayList<StreamingConnectionEvent>()
        val actor = actor(routes(3), factory, scheduler, listener = events::add)
        assertTrue(actor.start())
        scheduler.runNext()
        val preferred = factory.actors[0]
        val fallback = factory.actors[1]

        val ready = readyEvent(22, "untrusted-callback.example", 60_022)
        fallback.ready(ready)

        val publishedReady = events.single() as StreamingConnectionEvent.Ready
        assertEquals(22L, publishedReady.generation)
        assertSame(ready.response, publishedReady.response)
        assertEquals(ready.negotiatedCapabilityBits, publishedReady.negotiatedCapabilityBits)
        assertEquals("route-2.example", publishedReady.authenticatedRoute.routeHost)
        assertEquals(47_991, publishedReady.authenticatedRoute.quicPort)
        assertEquals(1, preferred.closeCalls.get())
        assertEquals(0, fallback.closeCalls.get())
        assertEquals(7L, actor.sendGetHostInfoRequest())
        assertEquals(0, preferred.hostInfoCalls.get())
        assertEquals(1, fallback.hostInfoCalls.get())

        preferred.ready(readyEvent(11, "late-loser.example", 60_011))
        preferred.fail(StreamingConnectionFailure.HANDSHAKE_FAILED)
        preferred.control(11)
        assertEquals(1, events.size)
        val retainedReady = events.single() as StreamingConnectionEvent.Ready
        assertEquals("route-2.example", retainedReady.authenticatedRoute.routeHost)
        assertEquals(47_991, retainedReady.authenticatedRoute.quicPort)
        assertEquals(1, fallback.hostInfoCalls.get())
        assertEquals(2, factory.actors.size)
    }

    /**
     * Verifies late loser media is neither published nor left retained after winner selection.
     */
    @Test
    fun lateLoserMediaIsOverwrittenBeforeDiscard() {
        val scheduler = FakeScheduler()
        val factory = FakeActorFactory()
        val events = ArrayList<StreamingConnectionEvent>()
        val actor = actor(routes(2), factory, scheduler, listener = events::add)
        assertTrue(actor.start())
        scheduler.runNext()
        val loser = factory.actors[0]
        factory.actors[1].ready(readyEvent(2, "actor-reported.example", 60_002))
        val accessUnit = byteArrayOf(0, 0, 0, 1, 5, 9)
        val pcm = shortArrayOf(11, -12, 13, -14)

        loser.emit(
            StreamingConnectionEvent.VideoAccessUnit(
                1,
                accessUnit,
                true,
                1,
                1,
            ),
        )
        loser.emit(
            StreamingConnectionEvent.AudioPcmBlock(
                1,
                pcm,
                0,
                0,
                0,
            ),
        )

        assertTrue(accessUnit.all { it == 0.toByte() })
        assertTrue(pcm.all { it == 0.toShort() })
        assertEquals(1, events.size)
        val publishedReady = events.single() as StreamingConnectionEvent.Ready
        assertEquals("route-2.example", publishedReady.authenticatedRoute.routeHost)
        assertEquals(47_991, publishedReady.authenticatedRoute.quicPort)
    }

    /**
     * Verifies concurrent READY callbacks still produce one winner and one READY publication.
     */
    @Test
    fun concurrentReadyCallbacksSelectExactlyOneWinner() {
        val scheduler = FakeScheduler()
        val factory = FakeActorFactory()
        val events = ArrayList<StreamingConnectionEvent>()
        val actor = actor(routes(2), factory, scheduler, listener = events::add)
        assertTrue(actor.start())
        scheduler.runNext()
        val gate = CountDownLatch(1)
        val done = CountDownLatch(2)
        val threads =
            factory.actors.mapIndexed { index, candidate ->
                Thread {
                    gate.await(5, TimeUnit.SECONDS)
                    candidate.ready(readyEvent(index.toLong() + 1))
                    done.countDown()
                }
            }
        threads.forEach(Thread::start)
        gate.countDown()
        assertTrue(done.await(5, TimeUnit.SECONDS))
        threads.forEach { it.join(5_000) }

        val publishedReady = events.filterIsInstance<StreamingConnectionEvent.Ready>().single()
        val winner = factory.actors.single { it.closeCalls.get() == 0 }
        assertEquals(winner.routeHost, publishedReady.authenticatedRoute.routeHost)
        assertEquals(
            if (winner.routeHost == "route-1.example") 47_990 else 47_991,
            publishedReady.authenticatedRoute.quicPort,
        )
        assertEquals(1, factory.actors.sumOf { it.closeCalls.get() })
        assertEquals(7L, actor.sendGetHostInfoRequest())
        assertEquals(1, factory.actors.sumOf { it.hostInfoCalls.get() })
    }

    /** Verifies winner selection records READY before publication and failures record nothing. */
    @Test
    fun recordsSelectedAuthenticatedWinnerBeforePublication() {
        val scheduler = FakeScheduler()
        val factory = FakeActorFactory()
        val readyPublished = AtomicBoolean(false)
        val records = ArrayList<RecordedReady>()
        val actor =
            actor(
                listOf(
                    route(1, priority = 0),
                    route(2, priority = 1, coordinateGeneration = 7),
                ),
                factory,
                scheduler,
                readyRecorder = { hostId, routeId, generation, routeHost, quicPort, readyAt ->
                    assertFalse(readyPublished.get())
                    records.add(
                        RecordedReady(
                            hostId.clone(),
                            routeId,
                            generation,
                            routeHost,
                            quicPort,
                            readyAt,
                        ),
                    )
                    throw IllegalStateException("history unavailable")
                },
                wallClock = { 1234L },
                listener = {
                    if (it is StreamingConnectionEvent.Ready) {
                        readyPublished.set(true)
                    }
                },
            )
        assertTrue(actor.start())
        scheduler.runNext()
        factory.actors[0].fail(StreamingConnectionFailure.HANDSHAKE_FAILED)
        assertTrue(records.isEmpty())

        factory.actors[1].ready(readyEvent(2))

        assertEquals(1, records.size)
        assertArrayEquals(HOST_ID, records.single().hostId)
        assertEquals(2L, records.single().routeId)
        assertEquals(7L, records.single().coordinateGeneration)
        assertEquals("route-2.example", records.single().routeHost)
        assertEquals(47_991, records.single().quicPort)
        assertEquals(1234L, records.single().readyAtEpochMillis)
        assertEquals(7L, actor.sendGetHostInfoRequest())
    }

    /**
     * Verifies a READY listener that closes and reconnects the same Host cannot reverse durable
     * observation order.
     */
    @Test
    fun reentrantSameHostReconnectPreservesReadyObservationOrder() {
        val recordedRouteIds = ArrayList<Long>()
        val secondFactory = FakeActorFactory()
        val secondActor =
            actor(
                listOf(route(2, priority = 0)),
                secondFactory,
                FakeScheduler(),
                readyRecorder = { _, routeId, _, _, _, _ -> recordedRouteIds.add(routeId) },
            )
        val firstFactory = FakeActorFactory()
        lateinit var firstActor: RouteRacingStreamingSessionActor
        firstActor =
            actor(
                listOf(route(1, priority = 0)),
                firstFactory,
                FakeScheduler(),
                readyRecorder = { _, routeId, _, _, _, _ -> recordedRouteIds.add(routeId) },
                listener = { event ->
                    if (event is StreamingConnectionEvent.Ready) {
                        firstActor.close()
                        assertTrue(secondActor.start())
                        secondFactory.actors.single().ready(readyEvent(2))
                    }
                },
            )
        assertTrue(firstActor.start())

        firstFactory.actors.single().ready(readyEvent(1))

        assertEquals(listOf(1L, 2L), recordedRouteIds)
    }

    /**
     * Verifies synchronous upper-layer close during READY cannot zero the history lookup key.
     */
    @Test
    fun synchronousReadyListenerCloseStillRecordsExactHostId() {
        val scheduler = FakeScheduler()
        val factory = FakeActorFactory()
        var recordedHostId: ByteArray? = null
        lateinit var actor: RouteRacingStreamingSessionActor
        actor =
            actor(
                routes(1),
                factory,
                scheduler,
                readyRecorder = { hostId, _, _, _, _, _ -> recordedHostId = hostId.clone() },
                listener = { event ->
                    if (event is StreamingConnectionEvent.Ready) {
                        actor.close()
                    }
                },
            )
        assertTrue(actor.start())

        factory.actors.single().ready(readyEvent(1))

        assertArrayEquals(HOST_ID, recordedHostId)
        assertEquals(
            1,
            factory.actors
                .single()
                .closeCalls
                .get(),
        )
        assertNull(actor.sendGetHostInfoRequest())
    }

    /**
     * Verifies the winner terminal is the only terminal forwarded after selection.
     */
    @Test
    fun forwardsOnlyWinnerTerminalAfterReady() {
        val scheduler = FakeScheduler()
        val factory = FakeActorFactory()
        val events = ArrayList<StreamingConnectionEvent>()
        val actor = actor(routes(2), factory, scheduler, listener = events::add)
        assertTrue(actor.start())
        scheduler.runNext()
        factory.actors[1].ready(readyEvent(2))

        factory.actors[0].fail(StreamingConnectionFailure.CLIENT_PROOF_FAILED)
        factory.actors[1].fail(StreamingConnectionFailure.TRANSPORT_CLOSED)
        factory.actors[0].closeNormally()

        assertEquals(2, events.size)
        assertTrue(events[0] is StreamingConnectionEvent.Ready)
        val terminal = events[1] as StreamingConnectionEvent.Failed
        assertEquals(StreamingConnectionFailure.TRANSPORT_CLOSED, terminal.reason)
        assertNull(actor.sendGetHostInfoRequest())
    }

    /**
     * Verifies caller close cancels the stagger, closes the active attempt, and rejects APIs.
     */
    @Test
    fun closeCancelsPendingStaggerAndActiveAttempt() {
        val scheduler = FakeScheduler()
        val factory = FakeActorFactory()
        val actor = actor(routes(2), factory, scheduler)
        assertTrue(actor.start())

        actor.close()
        actor.close()
        scheduler.runNext()

        assertEquals(1, factory.actors.size)
        assertEquals(
            1,
            factory.actors
                .single()
                .closeCalls
                .get(),
        )
        assertNull(actor.sendGetHostInfoRequest())
        assertEquals(
            DirectDisplayInputSubmitResult.NOT_READY,
            actor.sendDirectDisplayTouch(touchUpdate()),
        )
    }

    /**
     * Verifies the one-RTT ticket view never consumes a ticket but retains READY replacement.
     */
    @Test
    fun oneRttTicketViewDisablesTakeButDelegatesReplacement() {
        val delegate = FakeTicketStore()
        val view = OneRttEarlyAdmissionTicketStore(delegate)
        val binding = binding()
        val ticket = byteArrayOf(4, 5, 6)

        assertNull(view.take(binding))
        assertEquals(0, delegate.takeCalls.get())
        assertTrue(view.replace(binding, ticket))
        assertEquals(1, delegate.replaceCalls.get())
        assertArrayEquals(byteArrayOf(0, 0, 0), ticket)
        view.close()
        assertEquals(0, delegate.closeCalls.get())
    }

    /**
     * Verifies durable history runs after the READY callback boundary and clears its private key
     * even when the writer fails.
     */
    @Test
    fun asynchronousReadyRecorderNeverBlocksActorCallbackAndClearsLookupKey() {
        val writerStarted = CountDownLatch(1)
        val releaseWriter = CountDownLatch(1)
        val recordReturned = CountDownLatch(1)
        var writerHostReference: ByteArray? = null
        var copiedHostId: ByteArray? = null
        val recorder =
            AsynchronousRouteReadyRecorder(
                writer = { hostId, routeId, generation, routeHost, quicPort, readyAt ->
                    writerHostReference = hostId
                    copiedHostId = hostId.clone()
                    assertEquals(4L, routeId)
                    assertEquals(3L, generation)
                    assertEquals("route.example", routeHost)
                    assertEquals(47_989, quicPort)
                    assertEquals(5678L, readyAt)
                    writerStarted.countDown()
                    releaseWriter.await(2, TimeUnit.SECONDS)
                    throw IllegalStateException("database unavailable")
                },
            )
        val callerHostId = HOST_ID.clone()
        val recordThread =
            Thread {
                recorder.record(callerHostId, 4, 3, "route.example", 47_989, 5678)
                recordReturned.countDown()
            }

        try {
            recordThread.start()
            assertTrue(writerStarted.await(1, TimeUnit.SECONDS))
            assertTrue(recordReturned.await(1, TimeUnit.SECONDS))
            callerHostId.fill(0)
            releaseWriter.countDown()

            assertTrue(recorder.closeAndDrain())
            recordThread.join(1_000)

            assertArrayEquals(HOST_ID, copiedHostId)
            assertTrue(checkNotNull(writerHostReference).all { it == 0.toByte() })
        } finally {
            releaseWriter.countDown()
            recorder.close()
        }
    }

    /** Verifies an explicitly discarded write clears its key and can never reach storage. */
    @Test
    fun discardedRouteReadyWriteClearsKeyAndCannotRun() {
        val retainedHostId = HOST_ID.clone()
        val writerCalls = AtomicInteger(0)
        val task =
            RouteReadyWriteTask(
                retainedHostId,
                4,
                3,
                "route.example",
                47_989,
                5678,
            ) { _, _, _, _, _, _ ->
                writerCalls.incrementAndGet()
            }

        task.discard()
        task.run()

        assertTrue(retainedHostId.all { it == 0.toByte() })
        assertEquals(0, writerCalls.get())
    }

    /** Verifies graceful close drains every accepted write in serial order before returning. */
    @Test
    fun asynchronousReadyRecorderGracefullyDrainsAcceptedWrites() {
        val firstWriterStarted = CountDownLatch(1)
        val releaseFirstWriter = CountDownLatch(1)
        val routeIds = CopyOnWriteArrayList<Long>()
        val writerHostReferences = CopyOnWriteArrayList<ByteArray>()
        val recorder =
            AsynchronousRouteReadyRecorder(
                writer = { hostId, routeId, _, _, _, _ ->
                    writerHostReferences.add(hostId)
                    routeIds.add(routeId)
                    if (routeId == 1L) {
                        firstWriterStarted.countDown()
                        releaseFirstWriter.await(100, TimeUnit.MILLISECONDS)
                    }
                },
            )

        recorder.record(HOST_ID, 1, 1, "one.example", 47_989, 1)
        assertTrue(firstWriterStarted.await(1, TimeUnit.SECONDS))
        recorder.record(HOST_ID, 2, 1, "two.example", 47_990, 2)

        assertTrue(recorder.closeAndDrain())

        assertEquals(listOf(1L, 2L), routeIds)
        assertTrue(writerHostReferences.all { hostId -> hostId.all { it == 0.toByte() } })
    }

    /**
     * Verifies bounded forced close cancels queued work and reports an interrupt-ignoring writer.
     */
    @Test
    fun asynchronousReadyRecorderReportsWriterThatOutlivesBoundedClose() {
        val firstWriterStarted = CountDownLatch(1)
        val releaseFirstWriter = CountDownLatch(1)
        val firstWriterExited = CountDownLatch(1)
        val routeIds = CopyOnWriteArrayList<Long>()
        val recorder =
            AsynchronousRouteReadyRecorder(
                writer = { _, routeId, _, _, _, _ ->
                    routeIds.add(routeId)
                    if (routeId == 1L) {
                        firstWriterStarted.countDown()
                        var released = false
                        while (!released) {
                            try {
                                released = releaseFirstWriter.await(10, TimeUnit.MILLISECONDS)
                            } catch (_: InterruptedException) {
                                // Exercise a pathological durable writer that ignores interruption.
                            }
                        }
                        firstWriterExited.countDown()
                    }
                },
                gracefulDrainTimeoutMillis = 10,
                forcedTerminationTimeoutMillis = 10,
            )

        try {
            recorder.record(HOST_ID, 1, 1, "one.example", 47_989, 1)
            assertTrue(firstWriterStarted.await(1, TimeUnit.SECONDS))
            recorder.record(HOST_ID, 2, 1, "two.example", 47_990, 2)

            assertFalse(recorder.closeAndDrain())
            assertEquals(listOf(1L), routeIds)
        } finally {
            releaseFirstWriter.countDown()
            assertTrue(firstWriterExited.await(1, TimeUnit.SECONDS))
            recorder.close()
        }
    }

    private class TestVirtualMachineError : VirtualMachineError("fatal route construction")

    private class FakeScheduler : RouteRaceScheduler {
        class Task(
            val delayMillis: Long,
            val command: () -> Unit,
        ) : Closeable {
            private val canceled = AtomicBoolean(false)

            override fun close() {
                canceled.set(true)
            }

            fun run() {
                if (!canceled.get()) {
                    command()
                }
            }
        }

        val tasks = ArrayDeque<Task>()

        override fun schedule(
            delayMillis: Long,
            command: () -> Unit,
        ): Closeable = Task(delayMillis, command).also(tasks::addLast)

        fun runNext() {
            tasks.removeFirst().run()
        }
    }

    private class FakeActorFactory : StreamingSessionActorFactory {
        val actors = ArrayList<FakeActor>()
        val policies = ArrayList<StreamingEarlyAdmissionPolicy>()
        var activeActors = 0
        var maximumActiveActors = 0
        var startFailure: Throwable? = null

        override fun create(
            routeHost: String,
            port: Int,
            binding: HostSecurityBinding,
            capabilityBits: Long,
            softwareVersionUtf8: ByteArray,
            earlyAdmissionPolicy: StreamingEarlyAdmissionPolicy,
            listener: StreamingConnectionListener,
        ): StreamingSessionActor {
            assertEquals("Artemis/test", String(softwareVersionUtf8, StandardCharsets.UTF_8))
            policies.add(earlyAdmissionPolicy)
            return FakeActor(routeHost, listener, this, startFailure).also(actors::add)
        }

        fun actorStarted() {
            activeActors += 1
            maximumActiveActors = maxOf(maximumActiveActors, activeActors)
        }

        fun actorStopped() {
            activeActors -= 1
        }
    }

    private class FakeActor(
        val routeHost: String,
        private val listener: StreamingConnectionListener,
        private val owner: FakeActorFactory,
        private val startFailure: Throwable?,
    ) : StreamingSessionActor {
        val closeCalls = AtomicInteger()
        val hostInfoCalls = AtomicInteger()
        private val active = AtomicBoolean(false)

        override fun start(): Boolean {
            startFailure?.let { throw it }
            if (active.compareAndSet(false, true)) {
                owner.actorStarted()
            }
            return true
        }

        override fun sendGetHostInfoRequest(): Long? {
            hostInfoCalls.incrementAndGet()
            return 7
        }

        override fun sendGetDisplayListRequest(): Long? = 8

        override fun sendStartSessionRequest(request: StartSessionRequest): Long? = 9

        override fun sendSessionReadyRequest(request: SessionReadyRequest): Long? = 10

        override fun prepareSessionReplacement(successor: StartSessionRequest): Long? = 13

        override fun commitSessionReplacement(successor: SessionReadyRequest): Long? = 14

        override fun cancelSessionReplacement(): Long? = 15

        override fun requestIdr(): Long? = 11

        override fun requestFreshIdr(): Long? = 12

        override fun confirmVideoRecovery(frameId: Long): Boolean = true

        override fun sendDirectDisplayKey(update: DirectDisplayKeyUpdate): DirectDisplayInputSubmitResult =
            DirectDisplayInputSubmitResult.ACCEPTED

        override fun sendDirectDisplayPointer(update: DirectDisplayPointerUpdate): DirectDisplayInputSubmitResult =
            DirectDisplayInputSubmitResult.ACCEPTED

        override fun sendDirectDisplayTouch(update: DirectDisplayTouchUpdate): DirectDisplayInputSubmitResult =
            DirectDisplayInputSubmitResult.ACCEPTED

        override fun sendPingResponse(
            correlationId: Long,
            token: ByteArray,
        ): Boolean = true

        override fun finishControlStream(): Boolean = true

        override fun closeForResourceLimit() {
            close()
        }

        override fun close() {
            closeCalls.incrementAndGet()
            deactivate()
        }

        fun ready(event: StreamingConnectionEvent.Ready) {
            listener.onEvent(event)
        }

        fun fail(reason: StreamingConnectionFailure) {
            deactivate()
            listener.onEvent(StreamingConnectionEvent.Failed(1, reason, null))
        }

        fun closeNormally() {
            deactivate()
            listener.onEvent(StreamingConnectionEvent.Closed(1))
        }

        fun control(generation: Long) {
            listener.onEvent(
                StreamingConnectionEvent.ControlData(
                    generation,
                    122,
                    byteArrayOf(1),
                    false,
                ),
            )
        }

        fun emit(event: StreamingConnectionEvent) {
            listener.onEvent(event)
        }

        private fun deactivate() {
            if (active.compareAndSet(true, false)) {
                owner.actorStopped()
            }
        }
    }

    private class FakeTicketStore : EarlyAdmissionTicketStore {
        val takeCalls = AtomicInteger()
        val replaceCalls = AtomicInteger()
        val closeCalls = AtomicInteger()

        override fun take(binding: HostSecurityBinding): VolatileEarlyAdmissionTicket? {
            takeCalls.incrementAndGet()
            return VolatileEarlyAdmissionTicket(byteArrayOf(1))
        }

        override fun replace(
            binding: HostSecurityBinding,
            ticket: ByteArray,
        ): Boolean {
            replaceCalls.incrementAndGet()
            ticket.fill(0)
            return true
        }

        override fun close() {
            closeCalls.incrementAndGet()
        }
    }

    private companion object {
        data class RecordedReady(
            val hostId: ByteArray,
            val routeId: Long,
            val coordinateGeneration: Long,
            val routeHost: String,
            val quicPort: Int,
            val readyAtEpochMillis: Long,
        )

        val HOST_ID = ByteArray(16) { (it + 1).toByte() }

        fun actor(
            routes: List<PairedHostRoute>,
            factory: StreamingSessionActorFactory,
            scheduler: FakeScheduler,
            readyRecorder: (ByteArray, Long, Long, String, Int, Long) -> Unit =
                { _, _, _, _, _, _ -> },
            wallClock: () -> Long = { 1L },
            listener: (StreamingConnectionEvent) -> Unit = {},
        ): RouteRacingStreamingSessionActor =
            RouteRacingStreamingSessionActor(
                routes,
                binding(),
                0x7f,
                "Artemis/test".toByteArray(StandardCharsets.UTF_8),
                factory,
                scheduler,
                readyRecorder,
                wallClock,
                StreamingConnectionListener(listener),
            )

        fun routes(count: Int): List<PairedHostRoute> = (1..count).map { route(it.toLong(), priority = it - 1) }

        fun route(
            id: Long,
            priority: Int,
            lastReadyAt: Long? = null,
            readySequence: Long? = lastReadyAt,
            enabled: Boolean = true,
            coordinateGeneration: Long = 1,
        ): PairedHostRoute =
            PairedHostRoute(
                HOST_ID,
                id,
                "route-$id.example",
                47_989 + id.toInt(),
                enabled,
                priority,
                null,
                HostRouteSource.MANUAL,
                lastReadyAt,
                readySequence,
                coordinateGeneration,
            )

        fun binding(): HostSecurityBinding =
            HostSecurityBinding(
                HOST_ID,
                ByteArray(32) { (it + 33).toByte() },
                ByteArray(16) { (it + 65).toByte() },
                "route-race-test",
                CredentialScheme.ECDSA_P256_SHA256,
                ByteArray(32) { (it + 81).toByte() },
                1,
                1,
                0x7f,
                HostSecurityBinding.VISIBILITY_SHARED,
                null,
            )

        fun readyEvent(
            generation: Long,
            routeHost: String = "actor-reported.example",
            quicPort: Int = 60_000,
        ): StreamingConnectionEvent.Ready =
            StreamingConnectionEvent.Ready(
                generation,
                StreamingAdmissionResponse(
                    0x7f,
                    HOST_ID,
                    65_536,
                    16_777_216,
                ),
                0x7f,
                StreamingRouteCoordinates(routeHost, quicPort),
            )

        fun touchUpdate(): DirectDisplayTouchUpdate =
            DirectDisplayTouchUpdate(
                DirectDisplayTouchPhase.DOWN,
                DirectDisplayTouchContact(
                    contactId = 1,
                    normalizedX = 100,
                    normalizedY = 100,
                    normalizedPressure = 100,
                    normalizedMajor = 100,
                    normalizedMinor = 100,
                    rotationCentidegrees = 0,
                ),
            )
    }
}
