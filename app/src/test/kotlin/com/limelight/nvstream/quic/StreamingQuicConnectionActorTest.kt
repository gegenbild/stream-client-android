package com.limelight.nvstream.quic

import com.limelight.nvstream.quic.input.DirectDisplayInputCodec
import com.limelight.nvstream.quic.input.DirectDisplayInputSubmitResult
import com.limelight.nvstream.quic.input.DirectDisplayKeyUpdate
import com.limelight.nvstream.quic.input.DirectDisplayPointerUpdate
import com.limelight.nvstream.quic.input.DirectDisplayPointerButton
import com.limelight.nvstream.quic.input.DirectDisplayPointerPosition
import com.limelight.nvstream.quic.input.DirectDisplayTouchContact
import com.limelight.nvstream.quic.input.DirectDisplayTouchPhase
import com.limelight.nvstream.quic.input.DirectDisplayTouchUpdate
import com.limelight.nvstream.quic.transport.DirectInputSendConfig
import com.limelight.nvstream.quic.transport.DirectInputSenderTransition
import com.limelight.nvstream.quic.transport.H264VideoReceiveConfig
import com.limelight.nvstream.quic.transport.MediaReceiveGenerationConfig
import com.limelight.nvstream.quic.transport.OpusAudioReceiveConfig
import com.limelight.nvstream.quic.transport.OpusAudioReceiveLimits
import com.limelight.nvstream.quic.transport.QuicEarlyAdmissionAttempt
import com.limelight.nvstream.quic.transport.QuicNativeStatus
import com.limelight.nvstream.quic.transport.QuicTransport
import com.limelight.nvstream.quic.transport.QuicTransportConfig
import com.limelight.nvstream.quic.transport.QuicTransportEvent
import com.limelight.nvstream.quic.transport.QuicTransportListener
import com.limelight.nvstream.quic.transport.QuicVideoRecoveryReason
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Arrays
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executor
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * Exercises proof-first Streaming admission without loading JNI or Android Keystore.
 */
class StreamingQuicConnectionActorTest {
    /**
     * Verifies accepted PSK resumption normalizes Hello-then-Proof responses while retaining a
     * regular exporter Proof and never issuing a second logical CLIENT_HELLO.
     */
    @Test
    fun acceptedResumptionUsesEarlyHelloAndProofOnlyAdmission() {
        val tickets = VolatileEarlyAdmissionTicketStore()
        val fixture = Fixture(earlyTicketStore = tickets)
        val offered = byteArrayOf(21, 22, 23)
        try {
            assertTrue(tickets.replace(fixture.binding, offered))
            assertArrayEquals(ByteArray(3), offered)
            assertTrue(fixture.actor.start())
            assertTrue(waitUntil { fixture.transport.earlyStarted.get() })
            assertArrayEquals(byteArrayOf(21, 22, 23), fixture.transport.earlyTicket.get())
            assertArrayEquals(fixture.codec.earlyHello, fixture.transport.earlyHello.get())

            fixture.transport.emitHandshake(fixture.hostIdentity, resumed = true)
            assertTrue(waitUntil { fixture.proofs.pending.get() != null })
            fixture.transport.emitData(0, ByteArray(10) { 1 })
            fixture.transport.emitData(10, ByteArray(88) { 1 })
            fixture.awaitActor()
            assertNull(fixture.ready.get())
            assertTrue(fixture.transport.sends.isEmpty())
            fixture.proofs.succeed(byteArrayOf(9, 8, 7))
            assertTrue(waitUntil { fixture.transport.sends.size == 1 })
            assertArrayEquals(
                fixture.codec.proofOnlyBatch,
                fixture.transport.sends
                    .single()
                    .data,
            )
            fixture.transport.emitData(98, ByteArray(24) { 2 })

            assertTrue(waitUntil { fixture.ready.get() != null })
            assertEquals(1, fixture.transport.promoteCalls.get())
            assertNull(fixture.failed.get())
            assertNull(tickets.take(fixture.binding))
        } finally {
            fixture.close()
            tickets.close()
        }
    }

    /**
     * Verifies server-side Early Data rejection falls back on the same connection through
     * MsQuic's 1-RTT retransmission and still sends only the regular exporter Proof afterward.
     */
    @Test
    fun rejectedEarlyDataFallsBackOnSameConnectionWithoutHelloResend() {
        val tickets = VolatileEarlyAdmissionTicketStore()
        val fixture = Fixture(earlyTicketStore = tickets)
        try {
            assertTrue(tickets.replace(fixture.binding, byteArrayOf(31, 32)))
            assertTrue(fixture.actor.start())
            assertTrue(waitUntil { fixture.transport.earlyStarted.get() })
            fixture.transport.emitHandshake(fixture.hostIdentity, resumed = false)
            assertTrue(waitUntil { fixture.proofs.pending.get() != null })
            fixture.proofs.succeed(byteArrayOf(9, 8, 7))
            assertTrue(waitUntil { fixture.transport.sends.size == 1 })
            assertArrayEquals(
                fixture.codec.proofOnlyBatch,
                fixture.transport.sends
                    .single()
                    .data,
            )

            fixture.transport.emitData(0, ByteArray(122))
            assertTrue(waitUntil { fixture.ready.get() != null })
            assertEquals(1, fixture.transport.promoteCalls.get())
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
            tickets.close()
        }
    }

    /**
     * Verifies TLS resumption alone does not imply Early Data acceptance: a resumed connection
     * with a proof-first prefix follows the canonical retransmission fallback order.
     */
    @Test
    fun resumedTlsWithRejectedEarlyDataUsesProofFirstResponseOrder() {
        val tickets = VolatileEarlyAdmissionTicketStore()
        val fixture = Fixture(earlyTicketStore = tickets)
        try {
            assertTrue(tickets.replace(fixture.binding, byteArrayOf(35, 36)))
            assertTrue(fixture.actor.start())
            assertTrue(waitUntil { fixture.transport.earlyStarted.get() })
            fixture.transport.emitHandshake(fixture.hostIdentity, resumed = true)
            assertTrue(waitUntil { fixture.proofs.pending.get() != null })
            fixture.proofs.succeed(byteArrayOf(9, 8, 7))
            assertTrue(waitUntil { fixture.transport.sends.size == 1 })
            assertArrayEquals(
                fixture.codec.proofOnlyBatch,
                fixture.transport.sends
                    .single()
                    .data,
            )

            fixture.transport.emitData(0, ByteArray(122))
            assertTrue(waitUntil { fixture.ready.get() != null })
            assertEquals(1, fixture.transport.promoteCalls.get())
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
            tickets.close()
        }
    }

    /**
     * Verifies a fragmented proof-first response cannot begin while the Client Proof is still
     * signing and then cross the local proof-send barrier before it is classified.
     */
    @Test
    fun proofFirstResponseCannotBeginBeforeClientProofIsSent() {
        val tickets = VolatileEarlyAdmissionTicketStore()
        val fixture = Fixture(earlyTicketStore = tickets)
        try {
            assertTrue(tickets.replace(fixture.binding, byteArrayOf(37, 38)))
            assertTrue(fixture.actor.start())
            assertTrue(waitUntil { fixture.transport.earlyStarted.get() })
            fixture.transport.emitHandshake(fixture.hostIdentity, resumed = true)
            assertTrue(waitUntil { fixture.proofs.pending.get() != null })

            fixture.transport.emitData(0, ByteArray(10))
            fixture.awaitActor()
            assertNull(fixture.failed.get())
            fixture.proofs.succeed(byteArrayOf(9, 8, 7))
            assertTrue(waitUntil { fixture.transport.sends.size == 1 })

            fixture.transport.emitData(10, ByteArray(112))
            assertTrue(waitUntil { fixture.failed.get() != null })
            assertEquals(
                StreamingConnectionFailure.PROTOCOL_FAILED,
                requireNotNull(fixture.failed.get()).reason,
            )
            assertEquals(0, fixture.transport.promoteCalls.get())
            assertNull(fixture.ready.get())
        } finally {
            fixture.close()
            tickets.close()
        }
    }

    /**
     * Verifies one coalesced Hello, Proof, and post-READY suffix is reordered and published at the
     * exact physical stream offset without losing bytes.
     */
    @Test
    fun helloFirstProofAndReadySuffixCanShareOneCallback() {
        val tickets = VolatileEarlyAdmissionTicketStore()
        val fixture = Fixture(earlyTicketStore = tickets)
        try {
            assertTrue(tickets.replace(fixture.binding, byteArrayOf(37, 38)))
            assertTrue(fixture.actor.start())
            assertTrue(waitUntil { fixture.transport.earlyStarted.get() })
            fixture.transport.emitHandshake(fixture.hostIdentity, resumed = true)
            assertTrue(waitUntil { fixture.proofs.pending.get() != null })
            fixture.proofs.succeed(byteArrayOf(9, 8, 7))
            assertTrue(waitUntil { fixture.transport.sends.size == 1 })

            val combined = ByteArray(127) { 1 }
            fixture.transport.emitData(0, combined)
            assertTrue(waitUntil { fixture.ready.get() != null })
            assertTrue(waitUntil { fixture.controlData.size == 1 })
            assertEquals(122L, fixture.controlData.single().offset)
            assertArrayEquals(ByteArray(5) { 1 }, fixture.controlData.single().copyData())
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
            tickets.close()
        }
    }

    /**
     * Verifies a non-resumed transport cannot claim a provisional Hello-first response order.
     */
    @Test
    fun nonResumedTransportRejectsHelloFirstResponse() {
        val tickets = VolatileEarlyAdmissionTicketStore()
        val fixture = Fixture(earlyTicketStore = tickets)
        try {
            assertTrue(tickets.replace(fixture.binding, byteArrayOf(39, 40)))
            assertTrue(fixture.actor.start())
            assertTrue(waitUntil { fixture.transport.earlyStarted.get() })
            fixture.transport.emitHandshake(fixture.hostIdentity, resumed = false)
            assertTrue(waitUntil { fixture.proofs.pending.get() != null })
            fixture.proofs.succeed(byteArrayOf(9, 8, 7))
            assertTrue(waitUntil { fixture.transport.sends.size == 1 })

            fixture.transport.emitData(0, ByteArray(122) { 1 })
            assertTrue(waitUntil { fixture.failed.get() != null })
            assertEquals(
                StreamingConnectionFailure.PROTOCOL_FAILED,
                requireNotNull(fixture.failed.get()).reason,
            )
            assertNull(fixture.ready.get())
        } finally {
            fixture.close()
            tickets.close()
        }
    }

    /**
     * Verifies a fresh TLS ticket has no cache authority before complete local admission and is
     * destroyed instead of stored when the actor terminates early.
     */
    @Test
    fun resumptionTicketIsCachedOnlyAfterReadyAndClearedOnTerminalPath() {
        val tickets = VolatileEarlyAdmissionTicketStore()
        val fixture = Fixture(earlyTicketStore = tickets)
        try {
            assertTrue(fixture.actor.start())
            assertTrue(waitUntil { fixture.transport.started.get() })
            fixture.transport.emitHandshake(fixture.hostIdentity)
            assertTrue(waitUntil { fixture.proofs.pending.get() != null })
            fixture.transport.emitResumptionTicket(byteArrayOf(41, 42, 43))
            fixture.awaitActor()
            assertNull(tickets.take(fixture.binding))

            fixture.proofs.succeed(byteArrayOf(9, 8, 7))
            assertTrue(waitUntil { fixture.transport.sends.size == 1 })
            fixture.transport.emitData(0, ByteArray(122))
            assertTrue(waitUntil { fixture.ready.get() != null })
            val cached = requireNotNull(tickets.take(fixture.binding))
            val cachedBytes = cached.takeBytes()
            try {
                assertArrayEquals(byteArrayOf(41, 42, 43), cachedBytes)
            } finally {
                Arrays.fill(cachedBytes, 0.toByte())
                cached.close()
            }

            val terminalTickets = VolatileEarlyAdmissionTicketStore()
            val terminalFixture = Fixture(earlyTicketStore = terminalTickets)
            try {
                assertTrue(terminalFixture.actor.start())
                assertTrue(waitUntil { terminalFixture.transport.started.get() })
                terminalFixture.transport.emitHandshake(terminalFixture.hostIdentity)
                assertTrue(waitUntil { terminalFixture.proofs.pending.get() != null })
                terminalFixture.transport.emitResumptionTicket(byteArrayOf(51, 52))
                terminalFixture.awaitActor()
                val pendingReference = pendingTicketReference(terminalFixture.actor)
                assertArrayEquals(byteArrayOf(51, 52), pendingReference)
                terminalFixture.actor.close()
                assertTrue(waitUntil { terminalFixture.transport.closeCalls.get() == 1 })
                assertTrue(waitUntil { pendingReference.all { it == 0.toByte() } })
                assertNull(terminalTickets.take(terminalFixture.binding))
            } finally {
                terminalFixture.close()
                terminalTickets.close()
            }
        } finally {
            fixture.close()
            tickets.close()
        }
    }

    /**
     * Verifies local pre-start rejection permanently burns the removed ticket and fails only this
     * connection attempt instead of silently retrying with duplicate application data.
     */
    @Test
    fun localEarlyStartFailureBurnsTicketAndFailsAttempt() {
        val tickets = VolatileEarlyAdmissionTicketStore()
        val fixture = Fixture(earlyTicketStore = tickets)
        try {
            assertTrue(tickets.replace(fixture.binding, byteArrayOf(61, 62)))
            fixture.transport.acceptStart.set(false)
            assertTrue(fixture.actor.start())
            assertTrue(waitUntil { fixture.failed.get() != null })

            assertEquals(
                StreamingConnectionFailure.START_FAILED,
                requireNotNull(fixture.failed.get()).reason,
            )
            assertTrue(fixture.transport.earlyStarted.get())
            assertNull(tickets.take(fixture.binding))
            assertNull(fixture.proofs.pending.get())
        } finally {
            fixture.close()
            tickets.close()
        }
    }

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
     * Verifies fragmented GET_HOST_INFO is correlated, durably persisted, and acknowledged only
     * after the updater commits while raw callback bytes retain their original boundaries.
     */
    @Test
    fun hostInfoPersistsBeforeTypedAcknowledgement() {
        val fixture = Fixture()
        try {
            fixture.becomeReady()
            val response =
                HostInfoResponse(
                    3,
                    fixture.hostId,
                    "Sunshine test".toByteArray(),
                    "2026.7.30".toByteArray(),
                    47989,
                    0x7f,
                    8,
                    5,
                    0x3f,
                    2,
                    HostSecurityBinding.VISIBILITY_SHARED,
                )
            fixture.controlCodec.hostInfoResponse = response

            assertEquals(3L, fixture.actor.sendGetHostInfoRequest())
            assertTrue(waitUntil { fixture.transport.sends.size == 2 })
            fixture.transport.emitSendComplete(2)
            val frame = controlResponseFrame(0x0200, 3, byteArrayOf(7))
            fixture.transport.emitData(122, frame.copyOfRange(0, 11))
            fixture.transport.emitData(133, frame.copyOfRange(11, frame.size))

            assertTrue(waitUntil { fixture.hostInfoUpdates.size == 1 })
            assertEquals(2L, fixture.persistedGeneration.get())
            assertEquals(0x3fL, fixture.persistedAcl.get())
            assertEquals(
                HostSecurityBinding.VISIBILITY_SHARED,
                fixture.persistedVisibility.get(),
            )
            assertEquals(
                3L,
                fixture.hostInfoUpdates
                    .single()
                    .response.correlationId,
            )
            assertEquals(2, fixture.controlData.size)
            assertArrayEquals(frame.copyOfRange(0, 11), fixture.controlData[0].copyData())
            assertArrayEquals(
                frame.copyOfRange(11, frame.size),
                fixture.controlData[1].copyData(),
            )
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies GET_DISPLAY_LIST is reserved to its typed empty-request boundary and publishes the
     * strict Display Catalog before the unchanged raw Control callback.
     */
    @Test
    fun displayCatalogUsesExactPendingTypeAndPublishesTypedSnapshot() {
        val fixture = Fixture()
        try {
            fixture.becomeReady()
            val snapshot =
                DisplayCatalogSnapshot(
                    3,
                    7,
                    listOf(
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
                        ),
                    ),
                )
            fixture.controlCodec.displayCatalogSnapshot = snapshot

            assertEquals(3L, fixture.actor.sendGetDisplayListRequest())
            assertTrue(waitUntil { fixture.transport.sends.size == 2 })
            assertEquals(1, fixture.controlCodec.displayListRequestCalls.get())

            val frame = controlResponseFrame(0x0203, 3, byteArrayOf(9))
            fixture.transport.emitData(122, frame)

            assertTrue(waitUntil { fixture.displayCatalogs.size == 1 })
            assertEquals(snapshot, fixture.displayCatalogs.single().snapshot)
            assertEquals(
                fixture.transport.generation,
                fixture.displayCatalogs.single().generation,
            )
            assertEquals(1, fixture.controlData.size)
            assertArrayEquals(frame, fixture.controlData.single().copyData())
            assertTrue(
                fixture.events.indexOf(fixture.displayCatalogs.single()) <
                    fixture.events.indexOf(fixture.controlData.single()),
            )
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    @Test
    fun unsupportedCatalogExtensionReportsTheErrorWithoutDowngrading() {
        val fixture = Fixture(offeredDisplayExtensions = DisplayCatalogSnapshot.KNOWN_EXTENSIONS)
        try {
            fixture.becomeReady()
            assertEquals(3L, fixture.actor.sendGetDisplayListRequest())
            assertTrue(waitUntil { fixture.transport.sends.size == 2 })
            fixture.emitNextDirectControlFrame(controlFrame(0x0204, 3, 3, byteArrayOf(), status = 2))
            assertTrue(waitUntil { fixture.events.any { it is StreamingConnectionEvent.DisplayCatalogRequestFailed } })
            assertEquals(0, fixture.controlCodec.displayListRequestCalls.get())
            assertEquals(4L, fixture.actor.sendGetDisplayListRequest())
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    @Test
    fun extendedCatalogAcceptsOnlyTheOfferedFlags() {
        val supported = DisplayCatalogSnapshot.EXT_CURSOR
        val fixture = Fixture(offeredDisplayExtensions = supported)
        try {
            fixture.becomeReady()
            val payload = ByteBuffer.allocate(32).putShort(1).putShort(0).putInt(8).putLong(7)
                .putShort(3).putShort(0).putInt(8).putLong(supported).array()
            assertEquals(3L, fixture.actor.sendGetDisplayListRequest())
            fixture.controlCodec.displayCatalogSnapshot = DisplayCatalogSnapshot(3, 7, emptyList())
            fixture.emitNextDirectControlFrame(controlResponseFrame(0x0204, 3, payload))
            assertTrue(waitUntil { fixture.displayCatalogs.size == 1 })
            assertEquals(supported, fixture.displayCatalogs.single().snapshot.extensionBits)
            assertEquals(4L, fixture.actor.sendGetDisplayListRequest())
            ByteBuffer.wrap(payload).putLong(24, DisplayCatalogSnapshot.KNOWN_EXTENSIONS)
            fixture.emitNextDirectControlFrame(controlResponseFrame(0x0204, 4, payload))
            assertTrue(waitUntil { fixture.failed.get() != null })
            assertEquals(1, fixture.displayCatalogs.size)
        } finally {
            fixture.close()
        }
    }

    @Test
    fun cursorChannelsKeepEarlyShapeAndLatestPositionAcrossSequenceWrap() {
        val extensions = DisplayCatalogSnapshot.EXT_CURSOR or DisplayCatalogSnapshot.EXT_CURSOR_CHANNELS
        val fixture = Fixture(offeredDisplayExtensions = extensions, actorQueueCapacity = 2)
        try {
            fixture.becomeReady()
            assertEquals(3L, fixture.actor.sendGetDisplayListRequest())
            fixture.controlCodec.displayCatalogSnapshot = DisplayCatalogSnapshot(3, 7, emptyList())
            val catalog = ByteBuffer.allocate(32).putShort(1).putShort(0).putInt(8).putLong(7)
                .putShort(3).putShort(0).putInt(8).putLong(extensions).array()
            fixture.emitNextDirectControlFrame(controlResponseFrame(0x0204, 3, catalog))
            assertTrue(waitUntil { fixture.displayCatalogs.size == 1 })

            val response = startSessionResponse(correlationId = 4)
            fixture.controlCodec.startSessionResponse = response
            assertEquals(4L, fixture.actor.sendStartSessionRequest(startSessionRequest()))
            fixture.emitNextDirectControlFrame(controlResponseFrame(0x0320, 4, byteArrayOf(9)))
            assertTrue(waitUntil { fixture.startSessionSuccesses.size == 1 })
            val ready = SessionReadyRequest(response.copySessionId(), response.sessionWireId, response.mediaEpoch,
                1_000, 960, DEFAULT_MAXIMUM_ACCESS_UNIT_BYTES)
            assertEquals(5L, fixture.actor.sendSessionReadyRequest(ready))
            fun updates() = fixture.events.filterIsInstance<StreamingConnectionEvent.CursorUpdated>()
            val wire = response.sessionWireId.toInt()
            fun position(id: Int, sequence: Int, x: Int) = ByteBuffer.allocate(32)
                .putInt(9 shl 24).putInt(id).putInt(0).putInt(sequence)
                .putInt(800).putInt(600).putInt(x).putInt(7).array()
            fun shape(sequence: Int, color: Int) = ByteBuffer.allocate(100)
                .putInt(0x53514d31).putShort(0x0335).putShort(4).putInt(76).putInt(0).putLong(0)
                .putShort(1).putShort(0).putInt(4).putInt(wire)
                .putShort(2).putShort(0).putInt(4).putInt(sequence)
                .putShort(3).putShort(0).putInt(16).putInt(800).putInt(600).putInt(9).putInt(7)
                .putShort(4).putShort(0).putInt(20).putShort(1).putShort(1)
                .putInt(0).putInt(0).putShort(1).putShort(1).putInt(color).array()

            fixture.transport.emitCursor(shape(-2, 1))
            fixture.transport.emitCursor(position(wire, 1, 20))
            fixture.transport.emitCursor(position(wire + 1, 2, 99))
            fixture.awaitActor()
            assertTrue(updates().isEmpty())
            fixture.emitNextDirectControlFrame(controlResponseFrame(0x0321, 5, ByteArray(0)))
            assertTrue(waitUntil { updates().size == 1 })
            assertEquals(20, updates().single().cursor.x)
            assertArrayEquals(byteArrayOf(0, 0, 0, 1), updates().single().cursor.shape!!.copyBgra())
            assertTrue(fixture.events.indexOf(fixture.sessionReadySuccesses.single()) <
                fixture.events.indexOf(updates().single()))

            fixture.transport.emitCursor(position(wire, -1, 10))
            fixture.transport.emitCursor(shape(-1, 2))
            fixture.awaitActor()
            assertEquals(2, updates().size)
            assertEquals(20, updates().last().cursor.x)
            assertArrayEquals(byteArrayOf(0, 0, 0, 2), updates().last().cursor.shape!!.copyBgra())
            // Hold the actor while the position, shape and control deliveries contend for capacity.
            assertEquals(6L, fixture.actor.sendGetDisplayListRequest())
            fixture.controlCodec.displayCatalogSnapshot = DisplayCatalogSnapshot(6, 7, emptyList())
            val entered = java.util.concurrent.CountDownLatch(1)
            val unblock = java.util.concurrent.CountDownLatch(1)
            actorExecutor(fixture.actor).execute {
                entered.countDown()
                unblock.await(5, TimeUnit.SECONDS)
            }
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                for (i in 2..200) fixture.transport.emitCursor(position(wire, i, i))
                fixture.transport.emitCursor(shape(201, 3))
                fixture.emitNextDirectControlFrame(controlResponseFrame(0x0204, 6, catalog))
                for (i in 202..400) fixture.transport.emitCursor(position(wire, i, i))
                fixture.transport.emitCursor(position(wire, 399, 999))
            } finally {
                unblock.countDown()
            }
            assertTrue(waitUntil { updates().size >= 4 || fixture.failed.get() != null })
            assertEquals(4, updates().size)
            val shapeUpdate = updates()[2]
            assertArrayEquals(byteArrayOf(0, 0, 0, 3), shapeUpdate.cursor.shape!!.copyBgra())
            assertEquals(400, updates().last().cursor.x)
            assertNull(updates().last().cursor.shape)
            val catalogEvent = fixture.displayCatalogs.last()
            assertEquals(6L, catalogEvent.snapshot.correlationId)
            assertTrue(fixture.events.indexOf(shapeUpdate) < fixture.events.indexOf(catalogEvent))
            assertTrue(fixture.events.indexOf(catalogEvent) < fixture.events.indexOf(updates().last()))
            // The same coordinates on a fresh heartbeat must reach the UI. A replay must not.
            fixture.transport.emitCursor(position(wire, 401, 400))
            fixture.awaitActor()
            fixture.transport.emitCursor(position(wire, 401, 400))
            fixture.awaitActor()
            assertEquals(5, updates().size)
            assertEquals(400, updates().last().cursor.x)
            assertNull(updates().last().cursor.shape)
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies START_SESSION and SESSION_READY advance only through their exact typed response
     * owners.
     */
    @Test
    fun directSessionUsesStrictTypedRequestSequence() {
        val fixture = Fixture()
        try {
            fixture.becomeReady()
            val request = startSessionRequest()
            val response = startSessionResponse(correlationId = 3)
            fixture.controlCodec.startSessionResponse = response

            assertEquals(3L, fixture.actor.sendStartSessionRequest(request))
            assertNull(fixture.actor.sendStartSessionRequest(request))
            assertTrue(waitUntil { fixture.transport.sends.size == 2 })
            assertEquals(1, fixture.controlCodec.startSessionRequestCalls.get())
            assertTrue(fixture.controlCodec.startSessionRequests.single() === request)

            val startFrame = controlResponseFrame(0x0320, 3, byteArrayOf(9))
            fixture.transport.emitData(122, startFrame)

            assertTrue(waitUntil { fixture.startSessionSuccesses.size == 1 })
            assertTrue(fixture.startSessionSuccesses.single().request === request)
            assertTrue(fixture.startSessionSuccesses.single().response === response)
            val wrongReady =
                SessionReadyRequest(
                    response.copySessionId(),
                    response.sessionWireId + 1,
                    response.mediaEpoch,
                    1_000,
                    960,
                    DEFAULT_MAXIMUM_ACCESS_UNIT_BYTES,
                )
            assertNull(fixture.actor.sendSessionReadyRequest(wrongReady))
            assertEquals(0, fixture.controlCodec.sessionReadyRequestCalls.get())

            val ready =
                SessionReadyRequest(
                    response.copySessionId(),
                    response.sessionWireId,
                    response.mediaEpoch,
                    1_000,
                    960,
                    DEFAULT_MAXIMUM_ACCESS_UNIT_BYTES,
                )
            val sendCountAtVideoConfiguration = AtomicInteger(-1)
            val sendCountAtAudioConfiguration = AtomicInteger(-1)
            fixture.transport.configureVideoAction = {
                sendCountAtVideoConfiguration.set(fixture.transport.sends.size)
            }
            fixture.transport.configureAudioAction = {
                sendCountAtAudioConfiguration.set(fixture.transport.sends.size)
            }
            assertEquals(4L, fixture.actor.sendSessionReadyRequest(ready))
            assertNull(fixture.actor.sendSessionReadyRequest(ready))
            assertTrue(waitUntil { fixture.transport.sends.size == 3 })
            assertEquals(1, fixture.transport.videoConfigureCalls.get())
            assertEquals(1, fixture.transport.audioConfigureCalls.get())
            assertEquals(2, sendCountAtVideoConfiguration.get())
            assertEquals(2, sendCountAtAudioConfiguration.get())
            val configuredVideo = requireNotNull(fixture.transport.configuredVideo.get())
            assertEquals(response.sessionWireId, configuredVideo.sessionWireId)
            assertEquals(response.mediaEpoch, configuredVideo.mediaEpoch)
            assertEquals(ready.completeDatagram, configuredVideo.completeDatagram)
            assertEquals(ready.videoShard, configuredVideo.videoShard)
            assertEquals(
                ready.maximumVideoAccessUnitBytes,
                configuredVideo.maximumVideoAccessUnitBytes,
            )
            assertEquals(
                response.video.codecConfigurationGeneration,
                configuredVideo.codecConfigurationGeneration,
            )
            val configuredAudio = requireNotNull(fixture.transport.configuredAudio.get())
            assertEquals(response.sessionWireId, configuredAudio.sessionWireId)
            assertEquals(ready.completeDatagram, configuredAudio.completeDatagram)
            assertEquals(958, configuredAudio.maximumPacketBytes)
            assertEquals(1, fixture.controlCodec.sessionReadyRequestCalls.get())
            assertTrue(fixture.controlCodec.sessionReadyRequests.single() === ready)

            val readyFrame = controlResponseFrame(0x0321, 4, ByteArray(0))
            fixture.transport.emitData(122L + startFrame.size, readyFrame)

            assertTrue(waitUntil { fixture.sessionReadySuccesses.size == 1 })
            assertTrue(fixture.sessionReadySuccesses.single().request === ready)
            assertEquals(4L, fixture.sessionReadySuccesses.single().correlationId)
            assertNull(fixture.actor.sendStartSessionRequest(request))
            assertNull(fixture.actor.sendSessionReadyRequest(ready))
            assertEquals(2, fixture.controlData.size)
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies SESSION_READY installs exactly one sender bound to the accepted Stream Session
     * before any direct input can be submitted.
     */
    @Test
    fun sessionReadyConfiguresExactDirectInputSender() {
        val fixture = Fixture()
        try {
            val ready = fixture.becomeDirectStreaming()

            assertEquals(1, fixture.transport.inputConfigureCalls.get())
            val configuredInput = requireNotNull(fixture.transport.configuredInput.get())
            assertEquals(ready.sessionWireId, configuredInput.sessionWireId)
            assertTrue(configuredInput.realtimeInputEnabled)
            assertTrue(fixture.transport.reliableInputFrames.isEmpty())
            assertTrue(fixture.transport.inputDatagrams.isEmpty())
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies lifecycle edges and real-time moves share one nonzero sequence, a rejected MOVE
     * does not consume it, and every transient codec array is overwritten after native returns.
     */
    @Test
    fun directTouchUsesSharedSequenceAndClearsEncodedArrays() {
        val fixture = Fixture()
        try {
            val ready = fixture.becomeDirectStreaming()
            val down = directTouchUpdate(DirectDisplayTouchPhase.DOWN)
            val firstMove = directTouchUpdate(DirectDisplayTouchPhase.MOVE)
            val secondMove = directTouchUpdate(DirectDisplayTouchPhase.MOVE)
            val up = directTouchUpdate(DirectDisplayTouchPhase.UP)
            val cancel = directTouchUpdate(DirectDisplayTouchPhase.CANCEL)

            assertEquals(
                DirectDisplayInputSubmitResult.ACCEPTED,
                fixture.actor.sendDirectDisplayTouch(down),
            )
            fixture.transport.acceptInputDatagram.set(false)
            assertEquals(
                DirectDisplayInputSubmitResult.DROPPED,
                fixture.actor.sendDirectDisplayTouch(firstMove),
            )
            fixture.transport.acceptInputDatagram.set(true)
            assertEquals(
                DirectDisplayInputSubmitResult.ACCEPTED,
                fixture.actor.sendDirectDisplayTouch(secondMove),
            )
            assertEquals(
                DirectDisplayInputSubmitResult.ACCEPTED,
                fixture.actor.sendDirectDisplayTouch(up),
            )
            assertEquals(
                DirectDisplayInputSubmitResult.ACCEPTED,
                fixture.actor.sendDirectDisplayTouch(cancel),
            )

            assertEquals(
                listOf(1L, 2L, 2L, 3L, 4L),
                fixture.inputCodec.calls.map { it.inputSequence },
            )
            assertTrue(fixture.inputCodec.calls.all { it.inputSequence != 0L })
            assertEquals(
                listOf(
                    DirectDisplayTouchPhase.DOWN,
                    DirectDisplayTouchPhase.MOVE,
                    DirectDisplayTouchPhase.MOVE,
                    DirectDisplayTouchPhase.UP,
                    DirectDisplayTouchPhase.CANCEL,
                ),
                fixture.inputCodec.calls.map { it.phase },
            )
            assertEquals(
                listOf(null, ready.sessionWireId, ready.sessionWireId, null, null),
                fixture.inputCodec.calls.map { it.sessionWireId },
            )
            assertEquals(3, fixture.transport.reliableInputFrames.size)
            assertEquals(2, fixture.transport.inputDatagrams.size)
            assertTrue(
                fixture.inputCodec.encodedReferences.all { encoded ->
                    encoded.all { it == 0.toByte() }
                },
            )
            assertTrue(
                fixture.transport.reliableInputReferences.all { encoded ->
                    encoded.all { it == 0.toByte() }
                },
            )
            assertTrue(
                fixture.transport.inputDatagramReferences.all { encoded ->
                    encoded.all { it == 0.toByte() }
                },
            )
            assertTrue(
                fixture.transport.reliableInputFrames.all { encoded ->
                    encoded.any { it != 0.toByte() }
                },
            )
            assertTrue(
                fixture.transport.inputDatagrams.all { encoded ->
                    encoded.any { it != 0.toByte() }
                },
            )
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies negotiated keyboard edges share the touch sequence, retain modifier snapshots, and
     * overwrite every transient reliable frame after native accepts it.
     */
    @Test
    fun directPhysicalKeyboardUsesSharedSequenceAndClearsEncodedArrays() {
        val fixture =
            Fixture(
                clientCapabilityBits = StreamingAdmissionResponse.CAPABILITY_MASK,
                hostCapabilityBits = StreamingAdmissionResponse.CAPABILITY_MASK,
            )
        val controlDown = DirectDisplayKeyUpdate(0x0007, 0x00e0, true, 0x01)
        val aDown = DirectDisplayKeyUpdate(0x0007, 0x0004, true, 0x01)
        val aUp = DirectDisplayKeyUpdate(0x0007, 0x0004, false, 0x01)
        val controlUp = DirectDisplayKeyUpdate(0x0007, 0x00e0, false, 0x00)
        try {
            fixture.becomeDirectStreaming()
            assertEquals(
                DirectDisplayInputSubmitResult.ACCEPTED,
                fixture.actor.sendDirectDisplayTouch(
                    directTouchUpdate(DirectDisplayTouchPhase.DOWN),
                ),
            )
            for (update in listOf(controlDown, aDown, aUp, controlUp)) {
                assertEquals(
                    DirectDisplayInputSubmitResult.ACCEPTED,
                    fixture.actor.sendDirectDisplayKey(update),
                )
            }

            assertEquals(listOf(1L), fixture.inputCodec.calls.map { it.inputSequence })
            assertEquals(listOf(2L, 3L, 4L, 5L), fixture.inputCodec.keyCalls.map { it.inputSequence })
            assertEquals(
                listOf(controlDown, aDown, aUp, controlUp),
                fixture.inputCodec.keyCalls.map { it.update },
            )
            assertEquals(5, fixture.transport.reliableInputFrames.size)
            assertTrue(
                fixture.inputCodec.encodedReferences.all { encoded ->
                    encoded.all { it == 0.toByte() }
                },
            )
            assertTrue(
                fixture.transport.reliableInputReferences.all { encoded ->
                    encoded.all { it == 0.toByte() }
                },
            )
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies every additive wheel delta retains order in the shared reliable input sequence.
     */
    @Test
    fun directPointerScrollPreservesEveryOrderedDelta() {
        val fixture =
            Fixture(
                clientCapabilityBits = StreamingAdmissionResponse.CAPABILITY_MASK,
                hostCapabilityBits = StreamingAdmissionResponse.CAPABILITY_MASK,
            )
        val updates =
            (0 until 256).map { index ->
                DirectDisplayPointerUpdate.Scroll(DirectDisplayPointerPosition(1000, 2000), vertical = if (index % 2 == 0) index + 1 else -(index + 1),
                horizontal = if (index % 3 == 0) 120 else 0,)
            }
        try {
            fixture.becomeDirectStreaming()
            assertEquals(
                DirectDisplayInputSubmitResult.ACCEPTED,
                fixture.actor.sendDirectDisplayTouch(
                    directTouchUpdate(DirectDisplayTouchPhase.DOWN),
                ),
            )
            for (update in updates) {
                assertEquals(
                    DirectDisplayInputSubmitResult.ACCEPTED,
                    fixture.actor.sendDirectDisplayPointer(update),
                )
            }

            assertEquals(listOf(1L), fixture.inputCodec.calls.map { it.inputSequence })
            assertEquals((2L..257L).toList(), fixture.inputCodec.scrollCalls.map { it.inputSequence })
            assertEquals(updates, fixture.inputCodec.scrollCalls.map { it.update })
            assertEquals(257, fixture.transport.reliableInputFrames.size)
            assertTrue(
                fixture.inputCodec.encodedReferences.all { encoded ->
                    encoded.all { it == 0.toByte() }
                },
            )
            assertTrue(
                fixture.transport.reliableInputReferences.all { encoded ->
                    encoded.all { it == 0.toByte() }
                },
            )
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /** Verifies absolute motion and positioned reliable edges share one loss-aware sequence. */
    @Test
    fun directAbsolutePointerUsesPositionedButtonsAndScroll() {
        val fixture =
            Fixture(
                clientCapabilityBits = StreamingAdmissionResponse.CAPABILITY_MASK,
                hostCapabilityBits = StreamingAdmissionResponse.CAPABILITY_MASK,
            )
        val firstPosition = DirectDisplayPointerPosition(1000, 2000)
        val secondPosition = DirectDisplayPointerPosition(3000, 4000)
        val buttonDown =
            DirectDisplayPointerUpdate.Button(
                firstPosition,
                DirectDisplayPointerButton.LEFT,
                true,
            )
        val scroll = DirectDisplayPointerUpdate.Scroll(firstPosition, 120, -30)
        val buttonUp =
            DirectDisplayPointerUpdate.Button(
                secondPosition,
                DirectDisplayPointerButton.LEFT,
                false,
            )
        try {
            val ready = fixture.becomeDirectStreaming()
            assertEquals(
                DirectDisplayInputSubmitResult.ACCEPTED,
                fixture.actor.sendDirectDisplayPointer(
                    DirectDisplayPointerUpdate.Move(firstPosition),
                ),
            )
            assertEquals(
                DirectDisplayInputSubmitResult.ACCEPTED,
                fixture.actor.sendDirectDisplayPointer(buttonDown),
            )
            assertEquals(
                DirectDisplayInputSubmitResult.ACCEPTED,
                fixture.actor.sendDirectDisplayPointer(scroll),
            )
            fixture.transport.acceptInputDatagram.set(false)
            assertEquals(
                DirectDisplayInputSubmitResult.DROPPED,
                fixture.actor.sendDirectDisplayPointer(
                    DirectDisplayPointerUpdate.Move(secondPosition),
                ),
            )
            fixture.transport.acceptInputDatagram.set(true)
            assertEquals(
                DirectDisplayInputSubmitResult.ACCEPTED,
                fixture.actor.sendDirectDisplayPointer(
                    DirectDisplayPointerUpdate.Move(secondPosition),
                ),
            )
            assertEquals(
                DirectDisplayInputSubmitResult.ACCEPTED,
                fixture.actor.sendDirectDisplayPointer(buttonUp),
            )

            assertEquals(
                listOf(1L, 4L, 4L),
                fixture.inputCodec.pointerMoveCalls.map { it.inputSequence },
            )
            assertTrue(
                fixture.inputCodec.pointerMoveCalls.all {
                    it.sessionWireId == ready.sessionWireId
                },
            )
            assertEquals(
                listOf(2L, 5L),
                fixture.inputCodec.pointerButtonCalls.map { it.inputSequence },
            )
            assertEquals(
                listOf(buttonDown, buttonUp),
                fixture.inputCodec.pointerButtonCalls.map { it.update },
            )
            assertEquals(listOf(3L), fixture.inputCodec.scrollCalls.map { it.inputSequence })
            assertEquals(listOf(scroll), fixture.inputCodec.scrollCalls.map { it.update })
            assertEquals(3, fixture.transport.inputDatagrams.size)
            assertEquals(3, fixture.transport.reliableInputFrames.size)
            assertTrue(
                fixture.inputCodec.encodedReferences.all { encoded ->
                    encoded.all { it == 0.toByte() }
                },
            )
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    @Test
    fun capturedMotionAndClicksUseOneOrderedLaneOnlyWithTheSelectedExtension() {
        val capture = DisplayCatalogSnapshot.EXT_CAPTURED_POINTER
        val all = DisplayCatalogSnapshot.CAPTURE_EXTENSIONS
        for (selected in listOf(0L, capture, all)) {
            val fixture = Fixture(
                clientCapabilityBits = StreamingAdmissionResponse.CAPABILITY_MASK,
                hostCapabilityBits = StreamingAdmissionResponse.CAPABILITY_MASK,
                offeredDisplayExtensions = all,
            )
            try {
                fixture.becomeDirectStreaming(selected)
                val result = if (selected != 0L) DirectDisplayInputSubmitResult.ACCEPTED
                    else DirectDisplayInputSubmitResult.NOT_READY
                val delta = DirectDisplayPointerUpdate.Delta(-24, 12)
                val button = DirectDisplayPointerUpdate.Button(null, DirectDisplayPointerButton.LEFT, true)
                val scroll = DirectDisplayPointerUpdate.Scroll(null, 120, 0)
                for (update in listOf(delta, button, scroll)) {
                    assertEquals(result, fixture.actor.sendDirectDisplayPointer(update))
                }
                assertTrue(fixture.transport.inputDatagrams.isEmpty())
                if (selected != 0L) {
                    assertEquals(listOf(1L to delta), fixture.inputCodec.deltaCalls)
                    assertEquals(2L, fixture.inputCodec.pointerButtonCalls.single().inputSequence)
                    assertEquals(3L, fixture.inputCodec.scrollCalls.single().inputSequence)
                    assertEquals(3, fixture.transport.reliableInputFrames.size)
                } else {
                    assertTrue(fixture.transport.reliableInputFrames.isEmpty())
                    assertTrue(fixture.inputCodec.deltaCalls.isEmpty())
                }
                val viewDelta = DirectDisplayPointerUpdate.ViewDelta(-512, 1024)
                val expected = if (selected == all) DirectDisplayInputSubmitResult.ACCEPTED
                    else DirectDisplayInputSubmitResult.NOT_READY
                assertEquals(expected, fixture.actor.sendDirectDisplayPointer(viewDelta))
                if (selected == all) {
                    assertEquals(listOf(4L to viewDelta), fixture.inputCodec.viewDeltaCalls)
                    assertEquals(4, fixture.transport.reliableInputFrames.size)
                } else {
                    assertTrue(fixture.inputCodec.viewDeltaCalls.isEmpty())
                }
                assertNull(fixture.failed.get())
            } finally {
                fixture.close()
            }
        }
    }

    /** Verifies an unnegotiated Host never receives or encodes physical-keyboard input. */
    @Test
    fun directPhysicalKeyboardRequiresNegotiatedCapability() {
        val fixture = Fixture()
        try {
            fixture.becomeDirectStreaming()

            assertEquals(
                DirectDisplayInputSubmitResult.NOT_READY,
                fixture.actor.sendDirectDisplayKey(
                    DirectDisplayKeyUpdate(0x0007, 0x0004, true, 0),
                ),
            )
            assertEquals(
                DirectDisplayInputSubmitResult.NOT_READY,
                fixture.actor.sendDirectDisplayPointer(DirectDisplayPointerUpdate.Scroll(DirectDisplayPointerPosition(1000, 2000), 120, 0),),
            )
            assertTrue(fixture.inputCodec.keyCalls.isEmpty())
            assertTrue(fixture.inputCodec.scrollCalls.isEmpty())
            assertTrue(fixture.transport.reliableInputFrames.isEmpty())
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies a prepared successor remains invisible until commit, then atomically owns media,
     * input sequence one, and stale-predecessor callback filtering.
     */
    @Test
    fun replacementCommitPromotesDeferredMediaAndFreshInputGeneration() {
        val fixture = Fixture()
        try {
            fixture.becomeDirectStreaming()
            assertEquals(
                DirectDisplayInputSubmitResult.ACCEPTED,
                fixture.actor.sendDirectDisplayTouch(
                    directTouchUpdate(DirectDisplayTouchPhase.DOWN),
                ),
            )
            val (_, preparation) = fixture.prepareReplacementFromStreaming()
            assertEquals(
                DirectDisplayInputSubmitResult.ACCEPTED,
                fixture.actor.sendDirectDisplayTouch(
                    directTouchUpdate(DirectDisplayTouchPhase.MOVE),
                ),
            )

            val ready = fixture.replacementReadyRequest(preparation)
            assertEquals(6L, fixture.actor.commitSessionReplacement(ready))
            assertTrue(
                waitUntil {
                    fixture.transport.preparedVideo
                        .get()
                        ?.sessionWireId ==
                        preparation.successor.sessionWireId
                },
            )
            assertEquals(
                DirectDisplayInputSubmitResult.NOT_READY,
                fixture.actor.sendDirectDisplayTouch(
                    directTouchUpdate(DirectDisplayTouchPhase.MOVE),
                ),
            )

            fixture.transport.emitVideoAccessUnit(
                byteArrayOf(0, 0, 0, 1, 0x65),
                keyFrame = true,
                frameId = 101,
                codecConfigurationGeneration =
                    preparation.successor.video.codecConfigurationGeneration,
                sessionWireId = preparation.successor.sessionWireId,
            )
            fixture.transport.emitVideoRecoveryRequired()
            fixture.awaitActor()
            assertTrue(fixture.videoAccessUnits.isEmpty())
            assertEquals(0, fixture.controlCodec.requestIdrRequestCalls.get())

            fixture.emitNextDirectControlFrame(
                controlResponseFrame(0x0325, 6, ByteArray(0)),
            )
            assertTrue(waitUntil { fixture.replacementCommitted.size == 1 })
            assertTrue(waitUntil { fixture.videoAccessUnits.size == 1 })
            val committed = fixture.replacementCommitted.single()
            assertTrue(committed.directInputReady)
            assertEquals(
                preparation.successor.sessionWireId,
                fixture.transport.promotedMediaWireIds.single(),
            )
            assertTrue(
                fixture.events.indexOf(committed) <
                    fixture.events.indexOf(fixture.videoAccessUnits.single()),
            )

            assertEquals(
                DirectDisplayInputSubmitResult.ACCEPTED,
                fixture.actor.sendDirectDisplayTouch(
                    directTouchUpdate(DirectDisplayTouchPhase.MOVE),
                ),
            )
            assertEquals(
                1L,
                fixture.inputCodec.calls
                    .last()
                    .inputSequence,
            )
            assertEquals(
                preparation.successor.sessionWireId,
                fixture.inputCodec.calls
                    .last()
                    .sessionWireId,
            )

            fixture.transport.emitVideoAccessUnit(
                byteArrayOf(0, 0, 0, 1, 0x41),
                keyFrame = false,
                frameId = 102,
                codecConfigurationGeneration = acceptedVideo().codecConfigurationGeneration,
                sessionWireId = 0x0102_0304,
            )
            fixture.awaitActor()
            assertEquals(1, fixture.videoAccessUnits.size)
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    @Test
    fun rejectedAndCommittedReplacementsReconcileButtonsOnlyOnTheirOwnerWire() {
        val accepted = DirectDisplayInputSubmitResult.ACCEPTED
        val deferred = DirectDisplayInputSubmitResult.DEFERRED_BUTTON
        for (position in listOf(null, DirectDisplayPointerPosition(301, 702))) {
            for (committed in listOf(false, true)) {
                val extension = if (position == null) DisplayCatalogSnapshot.CAPTURE_EXTENSIONS else null
                val fixture = Fixture(clientCapabilityBits = StreamingAdmissionResponse.CAPABILITY_MASK,
                    hostCapabilityBits = StreamingAdmissionResponse.CAPABILITY_MASK, offeredDisplayExtensions = extension ?: 0)
                try {
                    val oldWire = fixture.becomeDirectStreaming(extension).sessionWireId
                    val left = DirectDisplayPointerUpdate.Button(position, DirectDisplayPointerButton.LEFT, true, oldWire)
                    val right = left.copy(button = DirectDisplayPointerButton.RIGHT)
                    val up = left.copy(pressed = false,
                        position = position?.let { DirectDisplayPointerPosition(801, 912) })
                    fun submit(button: DirectDisplayPointerUpdate.Button) = fixture.actor.sendDirectDisplayPointer(button)
                    assertEquals(accepted, submit(left))
                    val prepareId = if (extension == null) 5L else 6L
                    val (_, preparation) = fixture.prepareReplacementFromStreaming(prepareId)
                    val ready = fixture.replacementReadyRequest(preparation)
                    val commitId = prepareId + 1
                    assertEquals(commitId, fixture.actor.commitSessionReplacement(ready))
                    assertTrue(waitUntil { fixture.transport.sends.size == commitId.toInt() - 1 })

                    // The old left is released twice with an intervening press. Only the final
                    // release and the final right press belong on a surviving predecessor.
                    for (button in listOf(up, left, right, right.copy(pressed = false), up, right)) {
                        assertEquals(deferred, submit(button))
                    }
                    assertEquals(listOf(left), fixture.inputCodec.pointerButtonCalls.map { it.update })
                    assertEquals(DirectDisplayInputSubmitResult.NOT_READY,
                        submit(up.copy(sessionWireId = ready.sessionWireId)))

                    if (committed) {
                        fixture.emitNextDirectControlFrame(controlResponseFrame(0x0325, commitId, ByteArray(0)))
                        assertTrue(waitUntil { fixture.replacementCommitted.size == 1 })
                        assertEquals(DirectDisplayInputSubmitResult.NOT_READY, submit(up))
                        val newDown = right.copy(sessionWireId = ready.sessionWireId)
                        assertEquals(accepted, submit(newDown))
                        assertEquals(listOf(left, newDown), fixture.inputCodec.pointerButtonCalls.map { it.update })
                        assertEquals(listOf(1L, 1L), fixture.inputCodec.pointerButtonCalls.map { it.inputSequence })
                    } else {
                        fixture.emitNextDirectControlFrame(controlFrame(0x0325, 3, commitId, ByteArray(0),
                            ProtocolV1FailureStatus.CONFLICT.wireValue))
                        assertTrue(waitUntil { fixture.replacementCommitFailures.size == 1 })
                        // Reconciliation happened without another UI event, before subsequent input.
                        assertEquals(listOf(left, up, right), fixture.inputCodec.pointerButtonCalls.map { it.update })
                        assertEquals(accepted, submit(right.copy(pressed = false)))
                        assertEquals(listOf(1L, 2L, 3L, 4L),
                            fixture.inputCodec.pointerButtonCalls.map { it.inputSequence })
                    }
                    assertNull(fixture.failed.get())
                } finally {
                    fixture.close()
                }
            }
        }
    }

    @Test
    fun localCommitSubmissionRejectionRestoresButtonBeforeReopeningOldInput() {
        val fixture = Fixture(clientCapabilityBits = StreamingAdmissionResponse.CAPABILITY_MASK,
            hostCapabilityBits = StreamingAdmissionResponse.CAPABILITY_MASK)
        val resume = java.util.concurrent.CountDownLatch(1)
        try {
            val oldWire = fixture.becomeDirectStreaming().sessionWireId
            val down = DirectDisplayPointerUpdate.Button(DirectDisplayPointerPosition(100, 200),
                DirectDisplayPointerButton.LEFT, true, oldWire)
            val up = down.copy(pressed = false)
            assertEquals(DirectDisplayInputSubmitResult.ACCEPTED, fixture.actor.sendDirectDisplayPointer(down))
            val (_, preparation) = fixture.prepareReplacementFromStreaming()
            fixture.transport.acceptPreparedMediaConfiguration.set(false)
            actorExecutor(fixture.actor).execute { resume.await(5, TimeUnit.SECONDS) }
            assertEquals(6L, fixture.actor.commitSessionReplacement(fixture.replacementReadyRequest(preparation)))
            assertEquals(DirectDisplayInputSubmitResult.DEFERRED_BUTTON, fixture.actor.sendDirectDisplayPointer(up))
            resume.countDown()
            assertTrue(waitUntil { fixture.replacementLocalFailures.size == 1 })
            assertEquals(listOf(down, up), fixture.inputCodec.pointerButtonCalls.map { it.update })
            assertNull(fixture.failed.get())
        } finally {
            resume.countDown()
            fixture.close()
        }
    }

    /**
     * Verifies local successor receiver rejection rolls back without sending commit or resetting
     * predecessor input state, and the retained preparation remains cancellable.
     */
    @Test
    fun replacementReceiverRejectionPreservesPredecessorAndAllowsCancel() {
        val fixture = Fixture()
        try {
            fixture.becomeDirectStreaming()
            assertEquals(
                DirectDisplayInputSubmitResult.ACCEPTED,
                fixture.actor.sendDirectDisplayTouch(
                    directTouchUpdate(DirectDisplayTouchPhase.DOWN),
                ),
            )
            val (_, preparation) = fixture.prepareReplacementFromStreaming()
            fixture.transport.acceptPreparedMediaConfiguration.set(false)

            assertEquals(
                6L,
                fixture.actor.commitSessionReplacement(
                    fixture.replacementReadyRequest(preparation),
                ),
            )
            assertTrue(waitUntil { fixture.replacementLocalFailures.size == 1 })
            val failure = fixture.replacementLocalFailures.single()
            assertEquals(SessionReplacementStage.COMMIT, failure.stage)
            assertEquals(
                SessionReplacementLocalFailureReason.MEDIA_RECEIVER_REJECTED,
                failure.reason,
            )
            assertEquals(4, fixture.transport.sends.size)
            assertEquals(
                DirectDisplayInputSubmitResult.ACCEPTED,
                fixture.actor.sendDirectDisplayTouch(
                    directTouchUpdate(DirectDisplayTouchPhase.UP),
                ),
            )
            assertEquals(
                2L,
                fixture.inputCodec.calls
                    .last()
                    .inputSequence,
            )
            assertNull(fixture.failed.get())

            assertEquals(7L, fixture.actor.cancelSessionReplacement())
            assertTrue(waitUntil { fixture.transport.sends.size == 5 })
            fixture.emitNextDirectControlFrame(
                controlResponseFrame(0x0326, 7, ByteArray(0)),
            )
            assertTrue(waitUntil { fixture.replacementCancelled.size == 1 })
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies Host commit rejection destroys only the dormant native generation and leaves the
     * predecessor stream and input sender usable.
     */
    @Test
    fun replacementCommitConflictCancelsSuccessorAndKeepsPredecessor() {
        val fixture = Fixture()
        try {
            fixture.becomeDirectStreaming()
            val (_, preparation) = fixture.prepareReplacementFromStreaming()
            val ready = fixture.replacementReadyRequest(preparation)
            assertEquals(6L, fixture.actor.commitSessionReplacement(ready))
            assertTrue(waitUntil { fixture.transport.sends.size == 5 })

            fixture.emitNextDirectControlFrame(
                controlFrame(
                    messageType = 0x0325,
                    flags = 3,
                    correlationId = 6,
                    payload = ByteArray(0),
                    status = ProtocolV1FailureStatus.CONFLICT.wireValue,
                ),
            )
            assertTrue(waitUntil { fixture.replacementCommitFailures.size == 1 })
            assertEquals(
                preparation.successor.sessionWireId,
                fixture.transport.cancelledMediaWireIds.single(),
            )
            assertEquals(
                DirectDisplayInputSubmitResult.ACCEPTED,
                fixture.actor.sendDirectDisplayTouch(
                    directTouchUpdate(DirectDisplayTouchPhase.DOWN),
                ),
            )
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies a committed successor fences input until asynchronous predecessor lane retirement
     * publishes the exact successor readiness event.
     */
    @Test
    fun replacementInputRetirementFencesTouchesUntilNativeReady() {
        val fixture = Fixture()
        try {
            fixture.becomeDirectStreaming()
            val (_, preparation) = fixture.prepareReplacementFromStreaming()
            fixture.transport.inputReplacementTransition.set(
                DirectInputSenderTransition.RETIRING,
            )
            assertEquals(
                6L,
                fixture.actor.commitSessionReplacement(
                    fixture.replacementReadyRequest(preparation),
                ),
            )
            assertTrue(waitUntil { fixture.transport.sends.size == 5 })
            fixture.emitNextDirectControlFrame(
                controlResponseFrame(0x0325, 6, ByteArray(0)),
            )
            assertTrue(waitUntil { fixture.replacementCommitted.size == 1 })
            assertFalse(fixture.replacementCommitted.single().directInputReady)
            assertEquals(
                DirectDisplayInputSubmitResult.NOT_READY,
                fixture.actor.sendDirectDisplayTouch(
                    directTouchUpdate(DirectDisplayTouchPhase.DOWN),
                ),
            )

            fixture.transport.emitDirectInputSenderReady(
                preparation.successor.sessionWireId,
            )
            assertTrue(waitUntil { fixture.replacementInputReady.size == 1 })
            assertEquals(
                DirectDisplayInputSubmitResult.ACCEPTED,
                fixture.actor.sendDirectDisplayTouch(
                    directTouchUpdate(DirectDisplayTouchPhase.DOWN),
                ),
            )
            assertEquals(
                1L,
                fixture.inputCodec.calls
                    .last()
                    .inputSequence,
            )
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies a reliable lifecycle edge can never be treated as coalescible: native rejection
     * returns FAILED and closes the connection with the bounded-resource code.
     */
    @Test
    fun rejectedReliableDirectTouchFailsClosed() {
        val fixture = Fixture()
        try {
            fixture.becomeDirectStreaming()
            fixture.transport.acceptReliableInput.set(false)

            assertEquals(
                DirectDisplayInputSubmitResult.FAILED,
                fixture.actor.sendDirectDisplayTouch(
                    directTouchUpdate(DirectDisplayTouchPhase.DOWN),
                ),
            )

            assertTrue(waitUntil { fixture.transport.closeCalls.get() == 1 })
            assertEquals(0x1004L, fixture.transport.lastCloseCode.get())
            assertEquals(
                DirectDisplayInputSubmitResult.NOT_READY,
                fixture.actor.sendDirectDisplayTouch(
                    directTouchUpdate(DirectDisplayTouchPhase.UP),
                ),
            )
            assertTrue(
                fixture.inputCodec.encodedReferences.single().all {
                    it == 0.toByte()
                },
            )
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies direct touch remains outside the codec and native boundary before SESSION_READY and
     * after caller close has fenced the actor.
     */
    @Test
    fun directTouchIsGatedBeforeStreamingAndAfterClose() {
        val fixture = Fixture()
        val update = directTouchUpdate(DirectDisplayTouchPhase.DOWN)
        try {
            assertEquals(
                DirectDisplayInputSubmitResult.NOT_READY,
                fixture.actor.sendDirectDisplayTouch(update),
            )
            fixture.becomeReady()
            assertEquals(
                DirectDisplayInputSubmitResult.NOT_READY,
                fixture.actor.sendDirectDisplayTouch(update),
            )
            assertTrue(fixture.inputCodec.calls.isEmpty())

            fixture.actor.close()
            assertTrue(waitUntil { fixture.transport.closeCalls.get() == 1 })
            assertEquals(
                DirectDisplayInputSubmitResult.NOT_READY,
                fixture.actor.sendDirectDisplayTouch(update),
            )
            assertTrue(fixture.inputCodec.calls.isEmpty())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies a Host that omitted the atomic direct-input capability still starts a video/audio
     * session while leaving touch unavailable.
     */
    @Test
    fun sessionReadySucceedsWithoutHostDirectInputCapability() {
        val fixture =
            Fixture(
                hostCapabilityBits = 0x7fL and (1L shl 1).inv(),
            )
        try {
            val ready = fixture.advanceToSessionReadyResponse()
            fixture.emitNextDirectControlFrame(
                controlResponseFrame(0x0321, 4, ByteArray(0)),
            )

            assertTrue(waitUntil { fixture.sessionReadySuccesses.size == 1 })
            assertNull(fixture.failed.get())
            assertEquals(
                DirectDisplayInputSubmitResult.NOT_READY,
                fixture.actor.sendDirectDisplayTouch(
                    directTouchUpdate(DirectDisplayTouchPhase.DOWN),
                ),
            )
            assertEquals(0, fixture.transport.inputConfigureCalls.get())
            assertEquals(
                ready.sessionWireId,
                fixture.transport.configuredAudio
                    .get()
                    ?.sessionWireId,
            )
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies missing durable SEND_INPUT authorization disables input without blocking media.
     */
    @Test
    fun sessionReadySucceedsWithoutSendInputAuthorization() {
        val fixture =
            Fixture(
                observedAcl =
                    0x7fL and HostSecurityBinding.ACL_PERMISSION_SEND_INPUT.inv(),
            )
        try {
            fixture.advanceToSessionReadyResponse()
            fixture.emitNextDirectControlFrame(
                controlResponseFrame(0x0321, 4, ByteArray(0)),
            )

            assertTrue(waitUntil { fixture.sessionReadySuccesses.size == 1 })
            assertNull(fixture.failed.get())
            assertEquals(
                DirectDisplayInputSubmitResult.NOT_READY,
                fixture.actor.sendDirectDisplayTouch(
                    directTouchUpdate(DirectDisplayTouchPhase.DOWN),
                ),
            )
            assertEquals(0, fixture.transport.inputConfigureCalls.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies native sender configuration is part of the SESSION_READY security boundary and a
     * rejection prevents publication of a streaming session.
     */
    @Test
    fun sessionReadyFailsClosedWhenDirectInputSenderCannotBeConfigured() {
        val fixture = Fixture()
        try {
            val ready = fixture.advanceToSessionReadyResponse()
            fixture.transport.acceptInputConfiguration.set(false)
            fixture.emitNextDirectControlFrame(
                controlResponseFrame(0x0321, 4, ByteArray(0)),
            )

            assertTrue(waitUntil { fixture.failed.get() != null })
            assertEquals(
                StreamingConnectionFailure.PROTOCOL_FAILED,
                requireNotNull(fixture.failed.get()).reason,
            )
            assertEquals(1, fixture.transport.inputConfigureCalls.get())
            val configuredInput = requireNotNull(fixture.transport.configuredInput.get())
            assertEquals(ready.sessionWireId, configuredInput.sessionWireId)
            assertTrue(configuredInput.realtimeInputEnabled)
            assertTrue(fixture.sessionReadySuccesses.isEmpty())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies normal recovery calls coalesce both the wire request and its promised decoder IDR,
     * while proven fresh damage replaces only the answered promise.
     */
    @Test
    fun requestIdrCoalescesPendingAndAwaitingUntilFreshDamage() {
        val fixture = Fixture()
        try {
            val ready = fixture.becomeDirectStreaming()

            assertEquals(5L, fixture.actor.requestIdr())
            assertEquals(5L, fixture.actor.requestIdr())
            assertTrue(waitUntil { fixture.controlCodec.requestIdrRequestCalls.get() == 1 })
            assertEquals(listOf(5L), fixture.controlCodec.requestIdrCorrelations)
            val request = fixture.controlCodec.requestIdrRequests.single()
            assertTrue(request.matches(ready))
            assertEquals(0L, request.highestCompleteVideoFrame)
            assertEquals(QuicVideoRepair.IDR, request.preferredRepair)

            fixture.emitNextDirectControlFrame(
                controlResponseFrame(0x0332, 5, byteArrayOf(1)),
            )
            assertTrue(waitUntil { fixture.requestIdrSuccesses.size == 1 })
            assertEquals(
                QuicVideoRepair.IDR,
                fixture.requestIdrSuccesses
                    .single()
                    .response.selectedRepair,
            )

            assertEquals(5L, fixture.actor.requestIdr())
            assertEquals(5L, fixture.actor.requestIdr())
            assertEquals(1, fixture.controlCodec.requestIdrRequestCalls.get())
            assertEquals(6L, fixture.actor.requestFreshIdr())
            assertTrue(waitUntil { fixture.controlCodec.requestIdrRequestCalls.get() == 2 })
            assertEquals(listOf(5L, 6L), fixture.controlCodec.requestIdrCorrelations)
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies fresh damage during an unanswered wire request queues one reissue and allocates its
     * new correlation only after the old success is consumed.
     */
    @Test
    fun freshRecoveryDuringPendingQueuesExactlyOneReissue() {
        val fixture = Fixture()
        try {
            fixture.becomeDirectStreaming()

            assertEquals(5L, fixture.actor.requestIdr())
            assertTrue(waitUntil { fixture.controlCodec.requestIdrRequestCalls.get() == 1 })
            assertEquals(5L, fixture.actor.requestFreshIdr())
            assertEquals(5L, fixture.actor.requestFreshIdr())
            assertEquals(5L, fixture.actor.requestIdr())
            assertEquals(1, fixture.controlCodec.requestIdrRequestCalls.get())

            fixture.emitNextDirectControlFrame(
                controlResponseFrame(0x0332, 5, byteArrayOf(1)),
            )

            assertTrue(waitUntil { fixture.controlCodec.requestIdrRequestCalls.get() == 2 })
            assertEquals(listOf(5L, 6L), fixture.controlCodec.requestIdrCorrelations)
            assertEquals(6L, fixture.actor.requestIdr())
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies a new loss reported after a decoder-submitted IDR cannot be swallowed by the old
     * response that is still in flight.
     */
    @Test
    fun freshRecoveryAfterSubmittedIdrSurvivesOldResponseRace() {
        val fixture = Fixture()
        try {
            fixture.becomeDirectStreaming()

            assertEquals(5L, fixture.actor.requestIdr())
            assertTrue(waitUntil { fixture.controlCodec.requestIdrRequestCalls.get() == 1 })
            assertTrue(fixture.actor.confirmVideoRecovery(41))
            assertEquals(5L, fixture.actor.requestFreshIdr())

            fixture.emitNextDirectControlFrame(
                controlResponseFrame(0x0332, 5, byteArrayOf(1)),
            )

            assertTrue(waitUntil { fixture.controlCodec.requestIdrRequestCalls.get() == 2 })
            assertEquals(listOf(5L, 6L), fixture.controlCodec.requestIdrCorrelations)
            assertEquals(6L, fixture.actor.requestIdr())
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies a second native one-shot recovery notification is treated as proven fresh damage
     * after the first Host promise has completed.
     */
    @Test
    fun nativeRecoveryNotificationReissuesAnsweredRequest() {
        val fixture = Fixture()
        try {
            fixture.becomeDirectStreaming()
            fixture.transport.emitVideoRecoveryRequired()
            assertTrue(waitUntil { fixture.controlCodec.requestIdrRequestCalls.get() == 1 })
            fixture.emitNextDirectControlFrame(
                controlResponseFrame(0x0332, 5, byteArrayOf(1)),
            )
            assertTrue(waitUntil { fixture.requestIdrSuccesses.size == 1 })

            fixture.transport.emitVideoRecoveryRequired(
                QuicVideoRecoveryReason.CONFLICTING_SHARD,
            )

            assertTrue(waitUntil { fixture.controlCodec.requestIdrRequestCalls.get() == 2 })
            assertEquals(listOf(5L, 6L), fixture.controlCodec.requestIdrCorrelations)
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies an explicit Host rejection clears every queued fresh-demand bit and publishes one
     * typed failure without automatically retrying the rejected REQUEST_IDR.
     */
    @Test
    fun requestIdrErrorClearsQueuedReissueWithoutRetry() {
        val fixture = Fixture()
        try {
            fixture.becomeDirectStreaming()
            assertEquals(5L, fixture.actor.requestIdr())
            assertTrue(waitUntil { fixture.controlCodec.requestIdrRequestCalls.get() == 1 })
            assertEquals(5L, fixture.actor.requestFreshIdr())

            fixture.emitNextDirectControlFrame(
                controlFrame(
                    messageType = 0x0332,
                    flags = 3,
                    correlationId = 5,
                    payload = ByteArray(0),
                    status = ProtocolV1FailureStatus.CONFLICT.wireValue,
                ),
            )

            assertTrue(waitUntil { fixture.requestIdrFailures.size == 1 })
            val failure = fixture.requestIdrFailures.single()
            assertEquals(5L, failure.correlationId)
            assertEquals(ProtocolV1FailureStatus.CONFLICT, failure.status)
            assertEquals(1, fixture.controlCodec.requestIdrRequestCalls.get())
            assertTrue(fixture.requestIdrSuccesses.isEmpty())
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies a successful REQUEST_IDR response selecting unsupported reference invalidation is a
     * protocol violation rather than a usable Host repair promise.
     */
    @Test
    fun requestIdrRejectsUnsupportedSuccessfulRepairSelection() {
        val fixture = Fixture()
        try {
            fixture.becomeDirectStreaming()
            fixture.controlCodec.requestIdrSelectedRepair =
                QuicVideoRepair.REFERENCE_INVALIDATION
            assertEquals(5L, fixture.actor.requestIdr())
            assertTrue(waitUntil { fixture.controlCodec.requestIdrRequestCalls.get() == 1 })

            fixture.emitNextDirectControlFrame(
                controlResponseFrame(0x0332, 5, byteArrayOf(2)),
            )

            assertTrue(waitUntil { fixture.failed.get() != null })
            assertEquals(
                StreamingConnectionFailure.PROTOCOL_FAILED,
                requireNotNull(fixture.failed.get()).reason,
            )
            assertTrue(fixture.requestIdrSuccesses.isEmpty())
            assertTrue(fixture.requestIdrFailures.isEmpty())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies complete Video access units are held until SESSION_READY succeeds, published in
     * order with independent ownership, and then published directly while Streaming.
     */
    @Test
    fun videoAccessUnitsCrossTheActorOnlyAfterSessionReadySuccess() {
        val fixture = Fixture()
        try {
            fixture.becomeReady()
            val response = startSessionResponse(correlationId = 3)
            fixture.controlCodec.startSessionResponse = response
            assertEquals(3L, fixture.actor.sendStartSessionRequest(startSessionRequest()))
            assertTrue(waitUntil { fixture.transport.sends.size == 2 })
            val startFrame = controlResponseFrame(0x0320, 3, byteArrayOf(9))
            fixture.transport.emitData(122, startFrame)
            assertTrue(waitUntil { fixture.startSessionSuccesses.size == 1 })

            val ready =
                SessionReadyRequest(
                    response.copySessionId(),
                    response.sessionWireId,
                    response.mediaEpoch,
                    1_000,
                    960,
                    DEFAULT_MAXIMUM_ACCESS_UNIT_BYTES,
                )
            assertEquals(4L, fixture.actor.sendSessionReadyRequest(ready))
            assertTrue(waitUntil { fixture.transport.sends.size == 3 })

            val deferred = byteArrayOf(0, 0, 0, 1, 0x65, 1, 2, 3)
            fixture.transport.emitVideoAccessUnit(
                deferred,
                keyFrame = true,
                frameId = 41,
                codecConfigurationGeneration = response.video.codecConfigurationGeneration,
            )
            Arrays.fill(deferred, 0x7f.toByte())
            val pendingBarrier = java.util.concurrent.CountDownLatch(1)
            actorExecutor(fixture.actor).execute { pendingBarrier.countDown() }
            assertTrue(pendingBarrier.await(5, TimeUnit.SECONDS))
            assertTrue(fixture.videoAccessUnits.isEmpty())

            val readyFrame = controlResponseFrame(0x0321, 4, ByteArray(0))
            fixture.transport.emitData(122L + startFrame.size, readyFrame)
            assertTrue(waitUntil { fixture.videoAccessUnits.size == 1 })
            assertArrayEquals(
                byteArrayOf(0, 0, 0, 1, 0x65, 1, 2, 3),
                fixture.videoAccessUnitBytes[0],
            )
            assertTrue(fixture.videoAccessUnits[0].keyFrame)
            assertEquals(41L, fixture.videoAccessUnits[0].frameId)
            assertEquals(
                response.video.codecConfigurationGeneration,
                fixture.videoAccessUnits[0].codecConfigurationGeneration,
            )

            fixture.transport.emitVideoAccessUnit(
                byteArrayOf(0, 0, 1, 0x41, 4, 5),
                keyFrame = false,
                frameId = 42,
                codecConfigurationGeneration = response.video.codecConfigurationGeneration,
            )
            assertTrue(waitUntil { fixture.videoAccessUnits.size == 2 })
            assertArrayEquals(
                byteArrayOf(0, 0, 1, 0x41, 4, 5),
                fixture.videoAccessUnitBytes[1],
            )
            assertFalse(fixture.videoAccessUnits[1].keyFrame)
            assertEquals(42L, fixture.videoAccessUnits[1].frameId)
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies READY_PENDING retains only a bounded latest IDR chain, drops legal burst excess
     * without terminating, and publishes SESSION_READY success before the retained Video events.
     */
    @Test
    fun readyPendingVideoBurstDropsExcessAndLatestIdrReplacesOlderChain() {
        val fixture = Fixture()
        try {
            fixture.becomeReady()
            val response = startSessionResponse(correlationId = 3)
            fixture.controlCodec.startSessionResponse = response
            assertEquals(3L, fixture.actor.sendStartSessionRequest(startSessionRequest()))
            assertTrue(waitUntil { fixture.transport.sends.size == 2 })
            val startFrame = controlResponseFrame(0x0320, 3, byteArrayOf(9))
            fixture.transport.emitData(122, startFrame)
            assertTrue(waitUntil { fixture.startSessionSuccesses.size == 1 })

            val ready =
                SessionReadyRequest(
                    response.copySessionId(),
                    response.sessionWireId,
                    response.mediaEpoch,
                    1_000,
                    960,
                    64 * 1024,
                )
            assertEquals(4L, fixture.actor.sendSessionReadyRequest(ready))
            assertTrue(waitUntil { fixture.transport.sends.size == 3 })

            for (frameId in 1L..6L) {
                fixture.transport.emitVideoAccessUnit(
                    ByteArray(8) { frameId.toByte() },
                    keyFrame = frameId == 1L,
                    frameId = frameId,
                    codecConfigurationGeneration =
                        response.video.codecConfigurationGeneration,
                )
            }
            val firstBarrier = java.util.concurrent.CountDownLatch(1)
            actorExecutor(fixture.actor).execute { firstBarrier.countDown() }
            assertTrue(firstBarrier.await(5, TimeUnit.SECONDS))
            assertTrue(fixture.videoAccessUnits.isEmpty())
            assertTrue(
                fixture.transport.emittedVideoByteReferences
                    .subList(0, 4)
                    .all { bytes -> bytes.any { it != 0.toByte() } },
            )
            assertTrue(
                fixture.transport.emittedVideoByteReferences
                    .subList(4, 6)
                    .all { bytes -> bytes.all { it == 0.toByte() } },
            )

            fixture.transport.emitVideoAccessUnit(
                ByteArray(64 * 1024) { 7 },
                keyFrame = true,
                frameId = 7,
                codecConfigurationGeneration =
                    response.video.codecConfigurationGeneration,
            )
            fixture.transport.emitVideoAccessUnit(
                ByteArray(64 * 1024) { 8 },
                keyFrame = false,
                frameId = 8,
                codecConfigurationGeneration =
                    response.video.codecConfigurationGeneration,
            )
            fixture.transport.emitVideoAccessUnit(
                ByteArray(64 * 1024) { 9 },
                keyFrame = false,
                frameId = 9,
                codecConfigurationGeneration =
                    response.video.codecConfigurationGeneration,
            )
            fixture.transport.emitVideoAccessUnit(
                ByteArray(8) { 10 },
                keyFrame = false,
                frameId = 10,
                codecConfigurationGeneration =
                    response.video.codecConfigurationGeneration,
            )
            val replacementBarrier = java.util.concurrent.CountDownLatch(1)
            actorExecutor(fixture.actor).execute { replacementBarrier.countDown() }
            assertTrue(replacementBarrier.await(5, TimeUnit.SECONDS))
            assertTrue(
                fixture.transport.emittedVideoByteReferences
                    .subList(0, 6)
                    .all { bytes -> bytes.all { it == 0.toByte() } },
            )
            assertTrue(
                fixture.transport.emittedVideoByteReferences
                    .subList(6, 9)
                    .all { bytes -> bytes.any { it != 0.toByte() } },
            )
            assertTrue(
                fixture.transport.emittedVideoByteReferences[9]
                    .all { it == 0.toByte() },
            )
            assertNull(fixture.failed.get())

            val readyFrame = controlResponseFrame(0x0321, 4, ByteArray(0))
            fixture.transport.emitData(122L + startFrame.size, readyFrame)
            assertTrue(waitUntil { fixture.videoAccessUnits.size == 3 })
            assertEquals(
                listOf(7L, 8L, 9L),
                fixture.videoAccessUnits.map { it.frameId },
            )
            val readyIndex =
                fixture.events.indexOf(fixture.sessionReadySuccesses.single())
            val firstVideoIndex =
                fixture.events.indexOf(fixture.videoAccessUnits.first())
            assertTrue(readyIndex in 0 until firstVideoIndex)
            assertTrue(
                fixture.transport.emittedVideoByteReferences
                    .all { bytes -> bytes.all { it == 0.toByte() } },
            )
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies negotiated fixed Audio keeps only the two newest pre-success PCM blocks, publishes
     * them after SESSION_READY in timeline order, and overwrites every transferred buffer.
     */
    @Test
    fun audioPcmBlocksUseBoundedNewestQueueUntilSessionReadySuccess() {
        val fixture = Fixture()
        try {
            fixture.advanceToSessionReadyResponse()
            assertEquals(1, fixture.transport.audioConfigureCalls.get())

            for (blockIndex in 0..2) {
                fixture.transport.emitAudioPcmBlock(
                    ShortArray(OpusAudioReceiveLimits.PCM_VALUES_PER_BLOCK) {
                        (blockIndex + 1).toShort()
                    },
                    firstPcmSampleIndex =
                        blockIndex.toLong() *
                            OpusAudioReceiveLimits.BLOCK_SAMPLES_PER_CHANNEL,
                    recoveredPacketCount = blockIndex,
                    concealedPacketCount = 2 - blockIndex,
                )
                fixture.awaitActor()
            }

            assertTrue(fixture.audioPcmBlocks.isEmpty())
            assertTrue(
                fixture.transport.emittedAudioPcmReferences[0]
                    .all { it == 0.toShort() },
            )
            assertTrue(
                fixture.transport.emittedAudioPcmReferences
                    .subList(1, 3)
                    .all { pcm -> pcm.any { it != 0.toShort() } },
            )

            fixture.emitNextDirectControlFrame(
                controlResponseFrame(0x0321, 4, ByteArray(0)),
            )

            assertTrue(waitUntil { fixture.audioPcmBlocks.size == 2 })
            assertEquals(
                listOf(
                    OpusAudioReceiveLimits.BLOCK_SAMPLES_PER_CHANNEL.toLong(),
                    2L * OpusAudioReceiveLimits.BLOCK_SAMPLES_PER_CHANNEL,
                ),
                fixture.audioPcmBlocks.map { it.firstPcmSampleIndex },
            )
            assertEquals(
                listOf(1, 2),
                fixture.audioPcmBlocks.map { it.recoveredPacketCount },
            )
            assertEquals(
                listOf(1, 0),
                fixture.audioPcmBlocks.map { it.concealedPacketCount },
            )
            assertTrue(
                fixture.audioPcmBlockValues[0].all { it == 2.toShort() } &&
                    fixture.audioPcmBlockValues[1].all { it == 3.toShort() },
            )
            val readyIndex = fixture.events.indexOf(fixture.sessionReadySuccesses.single())
            val firstAudioIndex = fixture.events.indexOf(fixture.audioPcmBlocks.first())
            assertTrue(readyIndex in 0 until firstAudioIndex)
            assertTrue(
                fixture.transport.emittedAudioPcmReferences
                    .all { pcm -> pcm.all { it == 0.toShort() } },
            )
            assertTrue(
                fixture.audioPcmBlocks
                    .all { event ->
                        event.copyInterleavedPcm().all { it == 0.toShort() }
                    },
            )
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies an actor-thread Audio burst keeps the oldest consumable block and newest queued
     * block, clears every displaced PCM owner, and preserves an intervening Control publication.
     */
    @Test
    fun audioTransferBurstUsesTwoSlotsWithoutFailingStream() {
        val fixture = Fixture()
        val releaseActor = java.util.concurrent.CountDownLatch(1)
        try {
            fixture.becomeDirectStreaming()
            val actorBlocked = java.util.concurrent.CountDownLatch(1)
            actorExecutor(fixture.actor).execute {
                actorBlocked.countDown()
                releaseActor.await(5, TimeUnit.SECONDS)
            }
            assertTrue(actorBlocked.await(5, TimeUnit.SECONDS))

            for (blockIndex in 0..1) {
                fixture.transport.emitAudioPcmBlock(
                    ShortArray(OpusAudioReceiveLimits.PCM_VALUES_PER_BLOCK) {
                        (blockIndex + 1).toShort()
                    },
                    firstPcmSampleIndex =
                        blockIndex.toLong() *
                            OpusAudioReceiveLimits.BLOCK_SAMPLES_PER_CHANNEL,
                    recoveredPacketCount = blockIndex,
                    concealedPacketCount = 0,
                )
            }
            fixture.emitNextDirectControlFrame(pingRequestFrame(1, byteArrayOf(7)))
            for (blockIndex in 2..9) {
                fixture.transport.emitAudioPcmBlock(
                    ShortArray(OpusAudioReceiveLimits.PCM_VALUES_PER_BLOCK) {
                        (blockIndex + 1).toShort()
                    },
                    firstPcmSampleIndex =
                        blockIndex.toLong() *
                            OpusAudioReceiveLimits.BLOCK_SAMPLES_PER_CHANNEL,
                    recoveredPacketCount = blockIndex,
                    concealedPacketCount = 0,
                )
            }

            assertTrue(
                fixture.transport.emittedAudioPcmReferences[0].any {
                    it != 0.toShort()
                },
            )
            assertTrue(
                fixture.transport.emittedAudioPcmReferences
                    .subList(1, 9)
                    .all { pcm -> pcm.all { it == 0.toShort() } },
            )
            assertTrue(
                fixture.transport.emittedAudioPcmReferences[9].any {
                    it != 0.toShort()
                },
            )
            assertNull(fixture.failed.get())

            releaseActor.countDown()
            assertTrue(
                waitUntil {
                    fixture.audioPcmBlocks.size == 2 &&
                        fixture.hostPingRequests.size == 1
                },
            )
            assertEquals(
                listOf(
                    0L,
                    9L * OpusAudioReceiveLimits.BLOCK_SAMPLES_PER_CHANNEL,
                ),
                fixture.audioPcmBlocks.map { it.firstPcmSampleIndex },
            )
            assertEquals(
                listOf(1.toShort(), 10.toShort()),
                fixture.audioPcmBlockValues.map { it[0] },
            )
            val firstAudioIndex = fixture.events.indexOf(fixture.audioPcmBlocks.first())
            val pingIndex = fixture.events.indexOf(fixture.hostPingRequests.single())
            val newestAudioIndex = fixture.events.indexOf(fixture.audioPcmBlocks.last())
            assertTrue(firstAudioIndex in 0 until pingIndex)
            assertTrue(pingIndex in (firstAudioIndex + 1) until newestAudioIndex)
            assertTrue(
                fixture.transport.emittedAudioPcmReferences.all { pcm ->
                    pcm.all { it == 0.toShort() }
                },
            )
            assertNull(fixture.failed.get())
            assertNull(fixture.actorFatalFailure.get())
        } finally {
            releaseActor.countDown()
            fixture.close()
        }
    }

    /**
     * Verifies caller termination overwrites both queued Audio transfer slots before either can be
     * published, including the newest block retained after burst coalescing.
     */
    @Test
    fun closeClearsQueuedAudioTransferSlots() {
        val fixture = Fixture()
        val releaseActor = java.util.concurrent.CountDownLatch(1)
        try {
            fixture.becomeDirectStreaming()
            val actorBlocked = java.util.concurrent.CountDownLatch(1)
            actorExecutor(fixture.actor).execute {
                actorBlocked.countDown()
                releaseActor.await(5, TimeUnit.SECONDS)
            }
            assertTrue(actorBlocked.await(5, TimeUnit.SECONDS))

            for (blockIndex in 0..5) {
                fixture.transport.emitAudioPcmBlock(
                    ShortArray(OpusAudioReceiveLimits.PCM_VALUES_PER_BLOCK) {
                        (blockIndex + 1).toShort()
                    },
                    firstPcmSampleIndex =
                        blockIndex.toLong() *
                            OpusAudioReceiveLimits.BLOCK_SAMPLES_PER_CHANNEL,
                    recoveredPacketCount = 0,
                    concealedPacketCount = 0,
                )
            }
            fixture.actor.close()
            releaseActor.countDown()

            assertTrue(waitUntil { fixture.transport.closeCalls.get() == 1 })
            assertTrue(
                waitUntil {
                    fixture.transport.emittedAudioPcmReferences.all { pcm ->
                        pcm.all { it == 0.toShort() }
                    }
                },
            )
            assertTrue(fixture.audioPcmBlocks.isEmpty())
            assertNull(fixture.failed.get())
            assertNull(fixture.actorFatalFailure.get())
        } finally {
            releaseActor.countDown()
            fixture.close()
        }
    }

    /**
     * Verifies Audio is negotiated independently: a one-sided Audio advertisement preserves a
     * usable video-only session and never creates an Opus receiver.
     */
    @Test
    fun oneSidedAudioCapabilitySucceedsVideoOnly() {
        val fixture =
            Fixture(
                hostCapabilityBits =
                    0x7fL and
                        StreamingAdmissionResponse.CAPABILITY_AUDIO_DATAGRAM.inv(),
            )
        try {
            fixture.becomeDirectStreaming()

            assertEquals(1, fixture.transport.videoConfigureCalls.get())
            assertEquals(0, fixture.transport.audioConfigureCalls.get())
            assertEquals(1, fixture.transport.inputConfigureCalls.get())
            assertEquals(
                0L,
                requireNotNull(fixture.ready.get()).negotiatedCapabilityBits and
                    StreamingAdmissionResponse.CAPABILITY_AUDIO_DATAGRAM,
            )
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies Opus receiver rejection fails before the SESSION_READY frame reaches the wire.
     */
    @Test
    fun sessionReadyFailsClosedWhenAudioReceiverCannotBeConfigured() {
        val fixture = Fixture()
        try {
            fixture.becomeReady()
            val response = startSessionResponse(correlationId = 3)
            fixture.controlCodec.startSessionResponse = response
            assertEquals(3L, fixture.actor.sendStartSessionRequest(startSessionRequest()))
            assertTrue(waitUntil { fixture.transport.sends.size == 2 })
            fixture.emitNextDirectControlFrame(
                controlResponseFrame(0x0320, 3, byteArrayOf(9)),
            )
            assertTrue(waitUntil { fixture.startSessionSuccesses.size == 1 })

            fixture.transport.acceptAudioConfiguration.set(false)
            val ready =
                SessionReadyRequest(
                    response.copySessionId(),
                    response.sessionWireId,
                    response.mediaEpoch,
                    1_000,
                    960,
                    DEFAULT_MAXIMUM_ACCESS_UNIT_BYTES,
                )
            assertEquals(4L, fixture.actor.sendSessionReadyRequest(ready))

            assertTrue(waitUntil { fixture.failed.get() != null })
            assertEquals(1, fixture.transport.videoConfigureCalls.get())
            assertEquals(1, fixture.transport.audioConfigureCalls.get())
            assertEquals(2, fixture.transport.sends.size)
            assertEquals(0, fixture.transport.inputConfigureCalls.get())
            val configuredAudio = requireNotNull(fixture.transport.configuredAudio.get())
            assertEquals(response.sessionWireId, configuredAudio.sessionWireId)
            assertEquals(ready.completeDatagram, configuredAudio.completeDatagram)
            assertEquals(
                StreamingConnectionFailure.PROTOCOL_FAILED,
                requireNotNull(fixture.failed.get()).reason,
            )
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies a native receiver rejection prevents SESSION_READY from reaching the wire and
     * fail-closes the actor.
     */
    @Test
    fun sessionReadyFailsClosedWhenVideoReceiverCannotBeConfigured() {
        val fixture = Fixture()
        try {
            fixture.becomeReady()
            val response = startSessionResponse(correlationId = 3)
            fixture.controlCodec.startSessionResponse = response
            assertEquals(3L, fixture.actor.sendStartSessionRequest(startSessionRequest()))
            assertTrue(waitUntil { fixture.transport.sends.size == 2 })
            fixture.transport.emitData(
                122,
                controlResponseFrame(0x0320, 3, byteArrayOf(9)),
            )
            assertTrue(waitUntil { fixture.startSessionSuccesses.size == 1 })

            fixture.transport.acceptVideoConfiguration.set(false)
            val ready =
                SessionReadyRequest(
                    response.copySessionId(),
                    response.sessionWireId,
                    response.mediaEpoch,
                    1_000,
                    960,
                    DEFAULT_MAXIMUM_ACCESS_UNIT_BYTES,
                )
            assertEquals(4L, fixture.actor.sendSessionReadyRequest(ready))

            assertTrue(waitUntil { fixture.failed.get() != null })
            assertEquals(1, fixture.transport.videoConfigureCalls.get())
            assertEquals(2, fixture.transport.sends.size)
            assertEquals(
                StreamingConnectionFailure.PROTOCOL_FAILED,
                requireNotNull(fixture.failed.get()).reason,
            )
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies a standalone-valid START_SESSION response still fails closed when it selects an
     * unoffered codec or exceeds the exact request bitrate ceiling.
     */
    @Test
    fun startSessionResponseCannotViolateOriginatingRequest() {
        val incompatibleVideos =
            listOf(
                acceptedVideo(codec = QuicVideoCodec.AV1),
                acceptedVideo(bitrateKbps = 20_001),
            )
        for (video in incompatibleVideos) {
            val fixture = Fixture()
            try {
                fixture.becomeReady()
                fixture.controlCodec.startSessionResponse =
                    startSessionResponse(
                        correlationId = 3,
                        video = video,
                    )
                assertEquals(3L, fixture.actor.sendStartSessionRequest(startSessionRequest()))
                assertTrue(waitUntil { fixture.transport.sends.size == 2 })

                fixture.transport.emitData(
                    122,
                    controlResponseFrame(0x0320, 3, byteArrayOf(9)),
                )

                assertTrue(waitUntil { fixture.failed.get() != null })
                assertEquals(
                    StreamingConnectionFailure.PROTOCOL_FAILED,
                    requireNotNull(fixture.failed.get()).reason,
                )
                assertTrue(fixture.startSessionSuccesses.isEmpty())
                assertTrue(fixture.controlData.isEmpty())
            } finally {
                fixture.close()
            }
        }
    }

    /**
     * Verifies typed START_SESSION and SESSION_READY error responses consume only their exact
     * correlation and apply the direct-session retry state defined by the protocol.
     */
    @Test
    fun directSessionErrorsPublishTypedStatusAndApplyRetryState() {
        val fixture = Fixture()
        try {
            fixture.becomeReady()
            val request = startSessionRequest()
            assertEquals(3L, fixture.actor.sendStartSessionRequest(request))
            assertTrue(waitUntil { fixture.transport.sends.size == 2 })
            val startError =
                controlFrame(
                    messageType = 0x0320,
                    flags = 3,
                    correlationId = 3,
                    payload = ByteArray(0),
                    status = ProtocolV1FailureStatus.CONFLICT.wireValue,
                )
            fixture.transport.emitData(122, startError)

            assertTrue(waitUntil { fixture.startSessionFailures.size == 1 })
            assertEquals(
                ProtocolV1FailureStatus.CONFLICT,
                fixture.startSessionFailures.single().status,
            )
            assertTrue(fixture.startSessionFailures.single().request === request)
            assertEquals(4L, fixture.actor.sendStartSessionRequest(request))
            assertTrue(waitUntil { fixture.transport.sends.size == 3 })

            val response = startSessionResponse(correlationId = 4)
            fixture.controlCodec.startSessionResponse = response
            val startSuccess = controlResponseFrame(0x0320, 4, byteArrayOf(7))
            fixture.transport.emitData(122L + startError.size, startSuccess)
            assertTrue(waitUntil { fixture.startSessionSuccesses.size == 1 })

            val ready =
                SessionReadyRequest(
                    response.copySessionId(),
                    response.sessionWireId,
                    response.mediaEpoch,
                    1_000,
                    960,
                    DEFAULT_MAXIMUM_ACCESS_UNIT_BYTES,
                )
            assertEquals(5L, fixture.actor.sendSessionReadyRequest(ready))
            assertTrue(waitUntil { fixture.transport.sends.size == 4 })
            fixture.transport.emitVideoAccessUnit(
                byteArrayOf(0, 0, 0, 1, 0x65),
                keyFrame = true,
                frameId = 77,
                codecConfigurationGeneration =
                    response.video.codecConfigurationGeneration,
            )
            val pendingVideoBarrier = java.util.concurrent.CountDownLatch(1)
            actorExecutor(fixture.actor).execute {
                pendingVideoBarrier.countDown()
            }
            assertTrue(pendingVideoBarrier.await(5, TimeUnit.SECONDS))
            val pendingVideoBytes =
                fixture.transport.emittedVideoByteReferences.last()
            assertTrue(pendingVideoBytes.any { it != 0.toByte() })
            fixture.transport.emitAudioPcmBlock(
                ShortArray(OpusAudioReceiveLimits.PCM_VALUES_PER_BLOCK) { 7 },
                firstPcmSampleIndex = 0,
                recoveredPacketCount = 0,
                concealedPacketCount = 0,
            )
            fixture.awaitActor()
            val pendingAudioPcm = fixture.transport.emittedAudioPcmReferences.single()
            assertTrue(pendingAudioPcm.any { it != 0.toShort() })
            val readyError =
                controlFrame(
                    messageType = 0x0321,
                    flags = 3,
                    correlationId = 5,
                    payload = ByteArray(0),
                    status = ProtocolV1FailureStatus.CONFLICT.wireValue,
                )
            fixture.transport.emitData(
                122L + startError.size + startSuccess.size,
                readyError,
            )

            assertTrue(waitUntil { fixture.sessionReadyFailures.size == 1 })
            assertTrue(pendingVideoBytes.all { it == 0.toByte() })
            assertTrue(pendingAudioPcm.all { it == 0.toShort() })
            assertEquals(1, fixture.transport.audioResetCalls.get())
            assertEquals(
                ProtocolV1FailureStatus.CONFLICT,
                fixture.sessionReadyFailures.single().status,
            )
            assertTrue(fixture.sessionReadyFailures.single().request === ready)
            assertNull(fixture.actor.sendStartSessionRequest(request))
            val changedSelection =
                SessionReadyRequest(
                    response.copySessionId(),
                    response.sessionWireId,
                    response.mediaEpoch,
                    1_000,
                    944,
                    DEFAULT_MAXIMUM_ACCESS_UNIT_BYTES,
                )
            assertNull(fixture.actor.sendSessionReadyRequest(changedSelection))
            val exactRetry =
                SessionReadyRequest(
                    response.copySessionId(),
                    response.sessionWireId,
                    response.mediaEpoch,
                    ready.completeDatagram,
                    ready.videoShard,
                    ready.maximumVideoAccessUnitBytes,
                )
            assertEquals(6L, fixture.actor.sendSessionReadyRequest(exactRetry))
            assertTrue(waitUntil { fixture.transport.sends.size == 5 })
            assertEquals(1, fixture.transport.videoConfigureCalls.get())
            assertEquals(1, fixture.transport.audioConfigureCalls.get())
            assertTrue(fixture.controlCodec.sessionReadyRequests.last() === exactRetry)
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies a status that SESSION_READY cannot produce fails closed instead of inventing a
     * direct-session transition.
     */
    @Test
    fun sessionReadyRejectsStatusOutsideItsProtocolContract() {
        val fixture = Fixture()
        try {
            fixture.becomeReady()
            val request = startSessionRequest()
            val response = startSessionResponse(correlationId = 3)
            fixture.controlCodec.startSessionResponse = response
            assertEquals(3L, fixture.actor.sendStartSessionRequest(request))
            assertTrue(waitUntil { fixture.transport.sends.size == 2 })
            val startSuccess = controlResponseFrame(0x0320, 3, byteArrayOf(7))
            fixture.transport.emitData(122, startSuccess)
            assertTrue(waitUntil { fixture.startSessionSuccesses.size == 1 })

            val ready =
                SessionReadyRequest(
                    response.copySessionId(),
                    response.sessionWireId,
                    response.mediaEpoch,
                    1_000,
                    960,
                    DEFAULT_MAXIMUM_ACCESS_UNIT_BYTES,
                )
            assertEquals(4L, fixture.actor.sendSessionReadyRequest(ready))
            assertTrue(waitUntil { fixture.transport.sends.size == 3 })
            fixture.transport.emitData(
                122L + startSuccess.size,
                controlFrame(
                    messageType = 0x0321,
                    flags = 3,
                    correlationId = 4,
                    payload = ByteArray(0),
                    status = ProtocolV1FailureStatus.UNSUPPORTED_CONFIG.wireValue,
                ),
            )

            assertTrue(waitUntil { fixture.failed.get() != null })
            assertEquals(
                StreamingConnectionFailure.PROTOCOL_FAILED,
                requireNotNull(fixture.failed.get()).reason,
            )
            assertTrue(fixture.sessionReadyFailures.isEmpty())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies unknown response correlation fails before schema decode or durable mutation.
     */
    @Test
    fun unknownHostInfoCorrelationFailsClosed() {
        val fixture = Fixture()
        try {
            fixture.becomeReady()
            assertEquals(3L, fixture.actor.sendGetHostInfoRequest())
            assertTrue(waitUntil { fixture.transport.sends.size == 2 })

            fixture.transport.emitData(
                122,
                controlResponseFrame(0x0200, 4, byteArrayOf(7)),
            )

            assertTrue(waitUntil { fixture.failed.get() != null })
            assertEquals(
                StreamingConnectionFailure.PROTOCOL_FAILED,
                requireNotNull(fixture.failed.get()).reason,
            )
            assertNull(fixture.persistedGeneration.get())
            assertTrue(fixture.hostInfoUpdates.isEmpty())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies GET_HOST_INFO cannot switch the cryptographic Host after authenticated admission.
     */
    @Test
    fun hostInfoHostIdMismatchFailsBeforePersistence() {
        val fixture = Fixture()
        try {
            fixture.becomeReady()
            val wrongHostId = fixture.hostId.clone().also { it[15] = 99 }
            fixture.controlCodec.hostInfoResponse =
                HostInfoResponse(
                    3,
                    wrongHostId,
                    "Impostor".toByteArray(),
                    "2026.7.30".toByteArray(),
                    47989,
                    0x7f,
                    8,
                    5,
                    0x3f,
                    2,
                    HostSecurityBinding.VISIBILITY_SHARED,
                )
            assertEquals(3L, fixture.actor.sendGetHostInfoRequest())
            assertTrue(waitUntil { fixture.transport.sends.size == 2 })
            fixture.transport.emitData(
                122,
                controlResponseFrame(0x0200, 3, byteArrayOf(7)),
            )

            assertTrue(waitUntil { fixture.failed.get() != null })
            assertNull(fixture.persistedGeneration.get())
            assertTrue(fixture.hostInfoUpdates.isEmpty())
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
            val ready = fixture.events[0] as StreamingConnectionEvent.Ready
            assertEquals("host.example", ready.authenticatedRoute.routeHost)
            assertEquals(47_989, ready.authenticatedRoute.quicPort)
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

            val request = pingRequestFrame(1, byteArrayOf(4, 5))
            fixture.transport.emitData(122, request.copyOfRange(0, 3))
            fixture.transport.emitData(
                125,
                request.copyOfRange(3, request.size),
                fin = true,
            )

            assertTrue(waitUntil { fixture.controlData.size == 2 })
            val first = fixture.controlData[0]
            val second = fixture.controlData[1]
            assertEquals(122L, first.offset)
            assertArrayEquals(request.copyOfRange(0, 3), first.copyData())
            assertFalse(first.fin)
            assertEquals(125L, second.offset)
            assertArrayEquals(request.copyOfRange(3, request.size), second.copyData())
            assertTrue(second.fin)
            assertEquals(1, fixture.hostPingRequests.size)
            assertEquals(1L, fixture.hostPingRequests.single().correlationId)
            assertArrayEquals(
                byteArrayOf(4, 5),
                fixture.hostPingRequests.single().copyToken(),
            )
            assertTrue(fixture.actor.sendPingResponse(1, byteArrayOf(4, 5)))
            assertTrue(waitUntil { fixture.transport.sends.size == 2 })
            assertEquals(
                listOf(
                    StreamingConnectionEvent.Ready::class.java,
                    StreamingConnectionEvent.ControlData::class.java,
                    StreamingConnectionEvent.HostPingRequest::class.java,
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
     * Verifies Host request correlations use an independent but strictly monotonic namespace.
     */
    @Test
    fun duplicateHostPingCorrelationFailsClosed() {
        val fixture = Fixture()
        try {
            fixture.becomeReady()
            val first = pingRequestFrame(1, ByteArray(0))
            val duplicate = pingRequestFrame(1, byteArrayOf(7))
            fixture.transport.emitData(122, first)
            assertTrue(waitUntil { fixture.hostPingRequests.size == 1 })
            fixture.transport.emitData(122L + first.size, duplicate)

            assertTrue(waitUntil { fixture.failed.get() != null })
            assertEquals(
                StreamingConnectionFailure.PROTOCOL_FAILED,
                requireNotNull(fixture.failed.get()).reason,
            )
            assertEquals(1, fixture.hostPingRequests.size)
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

    /**
     * Verifies READY publication opens the reentrant send boundary before invoking the listener,
     * while protocol correlations remain independent from native completion tags.
     */
    @Test
    fun readyListenerCanQueueRequestButCannotAnswerUnknownPing() {
        val fixture = Fixture()
        val requestCorrelation = AtomicReference<Long?>()
        val pingAccepted = AtomicBoolean(false)
        try {
            fixture.setReadyAction {
                requestCorrelation.set(
                    fixture.actor.sendGetHostInfoRequest(),
                )
                pingAccepted.set(
                    fixture.actor.sendPingResponse(
                        1,
                        byteArrayOf(4, 5, 6),
                    ),
                )
            }

            fixture.becomeReady()

            assertTrue(waitUntil { fixture.transport.sends.size == 2 })
            assertEquals(3L, requestCorrelation.get())
            assertFalse(pingAccepted.get())
            assertEquals(listOf(1L, 2L), fixture.transport.sends.map { it.tag })
            assertEquals(1, fixture.controlCodec.requestCalls.get())
            assertTrue(fixture.controlCodec.pingTokens.isEmpty())
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies completion overwrites the actor-retained typed request frame without implying a
     * Host business acknowledgement.
     */
    @Test
    fun outboundRequestZeroizesEncodedFrameOnCompletion() {
        val fixture = Fixture()
        try {
            fixture.becomeReady()

            assertEquals(3L, fixture.actor.sendGetHostInfoRequest())

            assertTrue(waitUntil { fixture.transport.sends.size == 2 })
            val send = fixture.transport.sends.last()
            assertEquals(2L, send.tag)
            assertEquals(24, send.data.size)
            val encoded = fixture.controlCodec.encodedReferences.single()
            assertEquals(24, encoded.size)

            fixture.transport.emitSendComplete(send.tag)

            assertTrue(waitUntil { encoded.all { it == 0.toByte() } })
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies pre-READY calls are empty failures and accepted FIN permanently fences every later
     * request, response, and duplicate FIN call.
     */
    @Test
    fun outboundBoundaryRejectsPreReadyAndPostFinCalls() {
        val fixture = Fixture()
        try {
            assertNull(fixture.actor.sendGetHostInfoRequest())
            assertFalse(fixture.actor.sendPingResponse(3, byteArrayOf()))
            assertFalse(fixture.actor.finishControlStream())
            assertEquals(0, fixture.controlCodec.requestCalls.get())
            assertEquals(0, fixture.controlCodec.pingCalls.get())

            fixture.becomeReady()
            assertFalse(fixture.actor.sendPingResponse(0, byteArrayOf()))
            fixture.transport.emitData(
                122,
                pingRequestFrame(Long.MIN_VALUE, ByteArray(0)),
            )
            assertTrue(waitUntil { fixture.hostPingRequests.size == 1 })
            assertTrue(
                fixture.actor.sendPingResponse(
                    Long.MIN_VALUE,
                    byteArrayOf(),
                ),
            )
            assertTrue(fixture.actor.finishControlStream())
            assertNull(fixture.actor.sendGetHostInfoRequest())
            assertFalse(fixture.actor.sendPingResponse(3, byteArrayOf()))
            assertFalse(fixture.actor.finishControlStream())

            assertTrue(waitUntil { fixture.transport.sends.size == 3 })
            val fin = fixture.transport.sends.last()
            assertTrue(fin.fin)
            assertTrue(fin.data.isEmpty())
            assertEquals(3L, fin.tag)
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies the negotiated Host Control payload maximum is visible before READY listener
     * reentry and applies to the encoded payload rather than the complete 24-byte frame.
     */
    @Test
    fun negotiatedControlMaximumAcceptsExactRequestAndRejectsPlusOne() {
        val fixture = Fixture(maximumControlPayload = 3)
        val exactCorrelation = AtomicReference<Long?>()
        val oversizedCorrelation = AtomicReference<Long?>()
        try {
            fixture.setReadyAction {
                fixture.controlCodec.requestFrameSizeOverride = 27
                exactCorrelation.set(
                    fixture.actor.sendGetHostInfoRequest(),
                )
                fixture.controlCodec.requestFrameSizeOverride = 28
                oversizedCorrelation.set(
                    fixture.actor.sendGetHostInfoRequest(),
                )
            }

            fixture.becomeReady()

            assertEquals(3L, exactCorrelation.get())
            assertNull(oversizedCorrelation.get())
            assertTrue(waitUntil { fixture.transport.sends.size == 2 })
            assertEquals(
                27,
                fixture.transport.sends
                    .last()
                    .data.size,
            )
            assertTrue(
                fixture.controlCodec.encodedReferences[1].all {
                    it == 0.toByte()
                },
            )
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies the Host payload limit is checked after PING token TLV encoding, including its
     * eight-byte canonical field header.
     */
    @Test
    fun negotiatedControlMaximumIncludesEncodedPingTokenField() {
        val fixture = Fixture(maximumControlPayload = 10)
        try {
            fixture.becomeReady()
            val exact = pingRequestFrame(1, byteArrayOf(8, 9))
            val oversized = pingRequestFrame(2, byteArrayOf(8, 9))
            fixture.transport.emitData(122, exact)
            fixture.transport.emitData(122L + exact.size, oversized)
            assertTrue(waitUntil { fixture.hostPingRequests.size == 2 })

            assertFalse(
                fixture.actor.sendPingResponse(
                    1,
                    byteArrayOf(8, 7),
                ),
            )
            assertTrue(fixture.controlCodec.encodedReferences.isEmpty())

            assertTrue(
                fixture.actor.sendPingResponse(
                    1,
                    byteArrayOf(8, 9),
                ),
            )
            fixture.controlCodec.pingFrameSizeOverride = 35
            assertFalse(
                fixture.actor.sendPingResponse(
                    2,
                    byteArrayOf(8, 9),
                ),
            )

            assertTrue(waitUntil { fixture.transport.sends.size == 2 })
            assertEquals(
                34,
                fixture.transport.sends
                    .last()
                    .data.size,
            )
            val accepted = fixture.controlCodec.encodedReferences[0]
            val acceptedSend =
                fixture.transport.sends
                    .last()
            fixture.transport.emitSendComplete(acceptedSend.tag)
            assertTrue(waitUntil { accepted.all { it == 0.toByte() } })
            assertTrue(
                fixture.controlCodec.encodedReferences[1].all {
                    it == 0.toByte()
                },
            )
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies a codec cannot bypass actor framing defense with a truncated request or response
     * frame, and every rejected malformed buffer is overwritten without reaching transport.
     */
    @Test
    fun truncatedControlFramesAreRejectedAndZeroized() {
        val fixture = Fixture()
        try {
            fixture.becomeReady()
            fixture.controlCodec.requestFrameSizeOverride = 23
            fixture.controlCodec.pingFrameSizeOverride = 7
            fixture.transport.emitData(
                122,
                pingRequestFrame(1, ByteArray(0)),
            )
            assertTrue(waitUntil { fixture.hostPingRequests.size == 1 })

            assertNull(
                fixture.actor.sendGetHostInfoRequest(),
            )
            assertFalse(
                fixture.actor.sendPingResponse(
                    1,
                    byteArrayOf(),
                ),
            )

            assertEquals(1, fixture.transport.sends.size)
            assertEquals(2, fixture.controlCodec.encodedReferences.size)
            assertTrue(
                fixture.controlCodec.encodedReferences.all { frame ->
                    frame.all { it == 0.toByte() }
                },
            )
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies a codec callback cannot reenter request submission and invert the monotonic wire
     * order by queueing correlation four before the outer correlation three.
     */
    @Test
    fun controlCodecCannotReenterRequestSubmission() {
        val fixture = Fixture()
        val nestedResult = AtomicReference<Long?>()
        try {
            fixture.becomeReady()
            fixture.controlCodec.requestAction = {
                nestedResult.set(
                    fixture.actor.sendGetHostInfoRequest(),
                )
            }

            assertEquals(
                3L,
                fixture.actor.sendGetHostInfoRequest(),
            )

            assertNull(nestedResult.get())
            assertTrue(waitUntil { fixture.transport.sends.size == 2 })
            assertEquals(1, fixture.controlCodec.requestCalls.get())
            assertEquals(
                2L,
                fixture.transport.sends
                    .last()
                    .tag,
            )
            assertEquals(
                24,
                fixture.transport.sends
                    .last()
                    .data.size,
            )
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies a codec callback cannot queue FIN ahead of the request frame that the codec is
     * currently constructing.
     */
    @Test
    fun controlCodecCannotReenterFinishBeforeOuterRequest() {
        val fixture = Fixture()
        val nestedFinish = AtomicBoolean(true)
        try {
            fixture.becomeReady()
            fixture.controlCodec.requestAction = {
                nestedFinish.set(fixture.actor.finishControlStream())
            }

            assertEquals(
                3L,
                fixture.actor.sendGetHostInfoRequest(),
            )

            assertFalse(nestedFinish.get())
            assertTrue(waitUntil { fixture.transport.sends.size == 2 })
            fixture.controlCodec.requestAction = null
            assertTrue(fixture.actor.finishControlStream())
            assertTrue(waitUntil { fixture.transport.sends.size == 3 })
            assertFalse(fixture.transport.sends[1].fin)
            assertTrue(fixture.transport.sends[2].fin)
            assertNull(fixture.failed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies caller close reentered from an injectable codec wins the terminal claim and the
     * outer API recheck cannot report or submit a request afterward.
     */
    @Test
    fun codecReentrantClosePreventsOuterRequestAcceptance() {
        val fixture = Fixture()
        try {
            fixture.becomeReady()
            fixture.controlCodec.requestAction = {
                fixture.actor.close()
            }

            assertNull(
                fixture.actor.sendGetHostInfoRequest(),
            )

            assertTrue(waitUntil { fixture.transport.closeCalls.get() == 1 })
            assertEquals(1, fixture.transport.sends.size)
            assertTrue(
                fixture.controlCodec.encodedReferences.single().all {
                    it == 0.toByte()
                },
            )
            assertNull(fixture.failed.get())
            assertNull(fixture.closed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies bounded actor queue rejection is a local non-acceptance: it clears only the
     * rejected ledger entry, keeps READY alive, and allows retry after queue recovery.
     */
    @Test
    fun outboundQueueRejectionKeepsReadyAndAllowsRetry() {
        val fixture = Fixture(actorQueueCapacity = 1)
        val actorTaskEntered = java.util.concurrent.CountDownLatch(1)
        val releaseActorTask = java.util.concurrent.CountDownLatch(1)
        val queuedTaskCompleted = java.util.concurrent.CountDownLatch(1)
        try {
            fixture.becomeReady()
            val actorExecutor = actorExecutor(fixture.actor)
            actorExecutor.execute {
                actorTaskEntered.countDown()
                releaseActorTask.await(5, TimeUnit.SECONDS)
            }
            assertTrue(actorTaskEntered.await(5, TimeUnit.SECONDS))
            actorExecutor.execute {
                queuedTaskCompleted.countDown()
            }

            assertNull(
                fixture.actor.sendGetHostInfoRequest(),
            )

            assertEquals(0, fixture.transport.closeCalls.get())
            assertNull(fixture.failed.get())
            assertNull(fixture.closed.get())
            assertTrue(
                fixture.controlCodec.encodedReferences.single().all {
                    it == 0.toByte()
                },
            )

            releaseActorTask.countDown()
            assertTrue(queuedTaskCompleted.await(5, TimeUnit.SECONDS))
            assertEquals(
                4L,
                fixture.actor.sendGetHostInfoRequest(),
            )
            assertTrue(waitUntil { fixture.transport.sends.size == 2 })
            assertEquals(0, fixture.transport.closeCalls.get())
            assertNull(fixture.failed.get())
        } finally {
            releaseActorTask.countDown()
            fixture.close()
        }
    }

    /**
     * Verifies both logical send-count and encoded-byte limits include queued and native-accepted
     * writes until exact completion.
     */
    @Test
    fun outboundLedgerEnforcesCountAndByteBudgets() {
        val countFixture = Fixture()
        try {
            countFixture.becomeReady()
            assertEquals(
                (3L..10L).toList(),
                (1..8).map {
                    countFixture.actor.sendGetHostInfoRequest()
                },
            )
            assertNull(countFixture.actor.sendGetHostInfoRequest())
            assertTrue(waitUntil { countFixture.transport.sends.size == 9 })

            countFixture.transport.emitSendComplete(5)
            assertTrue(
                waitUntil {
                    countFixture.controlCodec.encodedReferences[3].all {
                        it == 0.toByte()
                    }
                },
            )
            countFixture.controlCodec.hostInfoResponse =
                HostInfoResponse(
                    6,
                    countFixture.hostId,
                    "Sunshine test".toByteArray(),
                    "2026.7.30".toByteArray(),
                    47989,
                    0x7f,
                    8,
                    5,
                    0x3f,
                    2,
                    HostSecurityBinding.VISIBILITY_SHARED,
                )
            val response = controlResponseFrame(0x0200, 6, byteArrayOf(7))
            countFixture.transport.emitData(122, response)
            assertTrue(waitUntil { countFixture.hostInfoUpdates.size == 1 })
            assertEquals(
                12L,
                countFixture.actor.sendGetHostInfoRequest(),
            )
            assertNull(countFixture.failed.get())
        } finally {
            countFixture.close()
        }

        val byteFixture = Fixture()
        try {
            byteFixture.becomeReady()
            byteFixture.controlCodec.requestFrameSizeOverride = 24 + 65_536
            repeat(3) {
                assertNotNull(byteFixture.actor.sendGetHostInfoRequest())
            }
            assertNull(byteFixture.actor.sendGetHostInfoRequest())
            assertNull(byteFixture.failed.get())
        } finally {
            byteFixture.close()
        }
    }

    /**
     * Verifies completions may arrive out of order, while an unknown or duplicate completion is a
     * protocol failure and terminal cleanup overwrites every still-pending frame.
     */
    @Test
    fun outboundCompletionOrderIsFreeButDuplicateFailsClosed() {
        val fixture = Fixture()
        try {
            fixture.becomeReady()
            assertNotNull(fixture.actor.sendGetHostInfoRequest())
            assertNotNull(fixture.actor.sendGetHostInfoRequest())
            assertTrue(waitUntil { fixture.transport.sends.size == 3 })

            fixture.transport.emitSendComplete(3)
            fixture.transport.emitSendComplete(2)
            assertTrue(
                waitUntil {
                    fixture.controlCodec.encodedReferences.all { frame ->
                        frame.all { it == 0.toByte() }
                    }
                },
            )
            assertNull(fixture.failed.get())

            fixture.transport.emitSendComplete(2)

            assertTrue(waitUntil { fixture.failed.get() != null })
            assertEquals(
                StreamingConnectionFailure.PROTOCOL_FAILED,
                requireNotNull(fixture.failed.get()).reason,
            )
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies request correlations never wrap into the Host replay window, while private
     * transport tags may wrap to two and skip tags that are still pending.
     */
    @Test
    fun correlationExhaustsButTransportTagWrapsSafely() {
        val correlationFixture = Fixture()
        try {
            correlationFixture.becomeReady()
            setPrivateLong(
                correlationFixture.actor,
                "nextCorrelationId",
                Long.MAX_VALUE,
            )

            assertEquals(
                Long.MAX_VALUE,
                correlationFixture.actor.sendGetHostInfoRequest(),
            )
            assertNull(correlationFixture.actor.sendGetHostInfoRequest())
            assertNull(correlationFixture.failed.get())
        } finally {
            correlationFixture.close()
        }

        val tagFixture = Fixture()
        try {
            tagFixture.becomeReady()
            assertEquals(
                3L,
                tagFixture.actor.sendGetHostInfoRequest(),
            )
            setPrivateLong(tagFixture.actor, "nextControlTag", Long.MAX_VALUE)
            assertEquals(
                4L,
                tagFixture.actor.sendGetHostInfoRequest(),
            )
            assertEquals(
                5L,
                tagFixture.actor.sendGetHostInfoRequest(),
            )

            assertTrue(waitUntil { tagFixture.transport.sends.size == 4 })
            assertEquals(
                listOf(2L, Long.MAX_VALUE, 3L),
                tagFixture.transport.sends
                    .drop(1)
                    .map { it.tag },
            )
            assertNull(tagFixture.failed.get())
        } finally {
            tagFixture.close()
        }
    }

    /**
     * Verifies a failed completion is terminal and overwrites the completed frame plus every
     * other write still retained by the actor ledger.
     */
    @Test
    fun failedOutboundCompletionFailsClosedAndClearsLedger() {
        val fixture = Fixture()
        try {
            fixture.becomeReady()
            assertNotNull(fixture.actor.sendGetHostInfoRequest())
            assertNotNull(fixture.actor.sendGetHostInfoRequest())
            assertTrue(waitUntil { fixture.transport.sends.size == 3 })

            fixture.transport.emitSendComplete(2, QuicNativeStatus.TRANSPORT_FAILURE)

            assertTrue(waitUntil { fixture.failed.get() != null })
            assertEquals(
                StreamingConnectionFailure.PROTOCOL_FAILED,
                requireNotNull(fixture.failed.get()).reason,
            )
            assertTrue(
                fixture.controlCodec.encodedReferences.all { frame ->
                    frame.all { it == 0.toByte() }
                },
            )
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies a native send rejection fails closed and overwrites the exact encoded request that
     * was already accepted by the non-blocking public boundary.
     */
    @Test
    fun nativeOutboundRejectionFailsClosedAndZeroizesFrame() {
        val fixture = Fixture()
        try {
            fixture.becomeReady()
            fixture.transport.acceptSends.set(false)

            assertEquals(
                3L,
                fixture.actor.sendGetHostInfoRequest(),
            )

            assertTrue(waitUntil { fixture.failed.get() != null })
            assertEquals(
                StreamingConnectionFailure.PROTOCOL_FAILED,
                requireNotNull(fixture.failed.get()).reason,
            )
            assertTrue(
                fixture.controlCodec.encodedReferences.single().all {
                    it == 0.toByte()
                },
            )
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies a synchronous non-fatal transport extension failure becomes one protocol failure,
     * clears the ledger, and cannot escape the bounded actor thread.
     */
    @Test
    fun synchronousNonFatalSendFailureFailsClosedWithoutEscaping() {
        val fixture = Fixture()
        try {
            fixture.becomeReady()
            fixture.transport.sendFailure = IllegalStateException("send failed")

            assertEquals(
                3L,
                fixture.actor.sendGetHostInfoRequest(),
            )

            assertTrue(waitUntil { fixture.failed.get() != null })
            assertEquals(
                StreamingConnectionFailure.PROTOCOL_FAILED,
                requireNotNull(fixture.failed.get()).reason,
            )
            assertTrue(
                fixture.controlCodec.encodedReferences.single().all {
                    it == 0.toByte()
                },
            )
            assertNull(fixture.actorFatalFailure.get())
            assertEquals(1, fixture.transport.closeCalls.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies a synchronous fatal transport extension failure runs terminal cleanup and then
     * reaches the actor thread's uncaught-failure boundary with its exact identity.
     */
    @Test
    fun synchronousFatalSendFailureCleansThenRethrows() {
        val fixture = Fixture()
        val fatal = TestVirtualMachineError()
        try {
            fixture.becomeReady()
            fixture.transport.sendFailure = fatal

            assertEquals(
                3L,
                fixture.actor.sendGetHostInfoRequest(),
            )

            assertTrue(waitUntil { fixture.actorFatalFailure.get() === fatal })
            assertTrue(waitUntil { fixture.transport.closeCalls.get() == 1 })
            assertTrue(
                fixture.controlCodec.encodedReferences.single().all {
                    it == 0.toByte()
                },
            )
            assertEquals(
                StreamingConnectionFailure.PROTOCOL_FAILED,
                requireNotNull(fixture.failed.get()).reason,
            )
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies only successful local FIN completion, peer FIN, and exact normal native closure
     * publish a non-failure terminal Closed event.
     */
    @Test
    fun completeBidirectionalFinPublishesGracefulClosed() {
        val fixture = Fixture()
        try {
            fixture.becomeReady()
            fixture.transport.emitData(122, ByteArray(0), fin = true)
            assertTrue(waitUntil { fixture.controlData.singleOrNull()?.fin == true })
            assertTrue(fixture.actor.finishControlStream())
            assertTrue(waitUntil { fixture.transport.sends.size == 2 })
            val finTag =
                fixture.transport.sends
                    .last()
                    .tag
            fixture.transport.emitSendComplete(finTag)
            fixture.transport.emitClosed()

            assertTrue(waitUntil { fixture.closed.get() != null })
            assertEquals(fixture.transport.generation, fixture.closed.get()?.generation)
            assertNull(fixture.failed.get())
            assertEquals(1, fixture.transport.closeCalls.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies a non-fatal Java transport-release exception cannot suppress an already-claimed
     * graceful Closed publication and strand the runtime reservation.
     */
    @Test
    fun gracefulCloseContainsNonFatalTransportReleaseFailure() {
        val fixture = Fixture()
        try {
            fixture.becomeReady()
            fixture.transport.emitData(122, ByteArray(0), fin = true)
            assertTrue(waitUntil { fixture.controlData.singleOrNull()?.fin == true })
            assertTrue(fixture.actor.finishControlStream())
            assertTrue(waitUntil { fixture.transport.sends.size == 2 })
            fixture.transport.emitSendComplete(
                fixture.transport.sends
                    .last()
                    .tag,
            )
            fixture.transport.closeFailure = IllegalStateException("release failed")

            fixture.transport.emitClosed()

            assertTrue(waitUntil { fixture.closed.get() != null })
            assertNull(fixture.failed.get())
            assertNull(fixture.actorFatalFailure.get())
            assertEquals(1, fixture.transport.closeCalls.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies native closure before local FIN completion remains a transport failure even if the
     * peer has already closed its sending direction.
     */
    @Test
    fun nativeCloseBeforeLocalFinCompletionFailsClosed() {
        val fixture = Fixture()
        try {
            fixture.becomeReady()
            fixture.transport.emitData(122, ByteArray(0), fin = true)
            assertTrue(waitUntil { fixture.controlData.singleOrNull()?.fin == true })
            assertTrue(fixture.actor.finishControlStream())
            assertTrue(waitUntil { fixture.transport.sends.size == 2 })

            fixture.transport.emitClosed()

            assertTrue(waitUntil { fixture.failed.get() != null })
            assertEquals(
                StreamingConnectionFailure.TRANSPORT_CLOSED,
                requireNotNull(fixture.failed.get()).reason,
            )
            assertNull(fixture.closed.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies native failure claims the terminal state before cleanup, so concurrent send and
     * caller close cannot reserve bytes or suppress the already-won Failed publication.
     */
    @Test
    fun nativeFailureClaimFencesSendAndSurvivesConcurrentClose() {
        val fixture = Fixture()
        val cleanupEntered = java.util.concurrent.CountDownLatch(1)
        val releaseCleanup = java.util.concurrent.CountDownLatch(1)
        try {
            fixture.becomeReady()
            fixture.proofs.cancelGenerationAction = {
                cleanupEntered.countDown()
                releaseCleanup.await(5, TimeUnit.SECONDS)
            }
            fixture.transport.emitClosed(
                status = QuicNativeStatus.TRANSPORT_FAILURE,
                appCode = 0x1001,
            )
            assertTrue(cleanupEntered.await(5, TimeUnit.SECONDS))
            val codecCalls = fixture.controlCodec.requestCalls.get()

            assertNull(fixture.actor.sendGetHostInfoRequest())
            fixture.actor.close()
            assertEquals(codecCalls, fixture.controlCodec.requestCalls.get())

            releaseCleanup.countDown()

            assertTrue(waitUntil { fixture.failed.get() != null })
            assertEquals(
                StreamingConnectionFailure.TRANSPORT_CLOSED,
                requireNotNull(fixture.failed.get()).reason,
            )
            assertNull(fixture.closed.get())
            assertEquals(1, fixture.transport.closeCalls.get())
        } finally {
            releaseCleanup.countDown()
            fixture.close()
        }
    }

    /**
     * Verifies graceful native closure claims terminal publication before cleanup, so a concurrent
     * caller close cannot replace or suppress the Closed event.
     */
    @Test
    fun gracefulClaimSurvivesConcurrentCallerClose() {
        val fixture = Fixture()
        val cleanupEntered = java.util.concurrent.CountDownLatch(1)
        val releaseCleanup = java.util.concurrent.CountDownLatch(1)
        try {
            fixture.becomeReady()
            fixture.transport.emitData(122, ByteArray(0), fin = true)
            assertTrue(waitUntil { fixture.controlData.singleOrNull()?.fin == true })
            assertTrue(fixture.actor.finishControlStream())
            assertTrue(waitUntil { fixture.transport.sends.size == 2 })
            fixture.transport.emitSendComplete(
                fixture.transport.sends
                    .last()
                    .tag,
            )
            fixture.proofs.cancelGenerationAction = {
                cleanupEntered.countDown()
                releaseCleanup.await(5, TimeUnit.SECONDS)
            }

            fixture.transport.emitClosed()
            assertTrue(cleanupEntered.await(5, TimeUnit.SECONDS))
            val codecCalls = fixture.controlCodec.requestCalls.get()
            assertNull(fixture.actor.sendGetHostInfoRequest())
            assertEquals(codecCalls, fixture.controlCodec.requestCalls.get())
            fixture.actor.close()
            releaseCleanup.countDown()

            assertTrue(waitUntil { fixture.closed.get() != null })
            assertNull(fixture.failed.get())
            assertEquals(1, fixture.transport.closeCalls.get())
        } finally {
            releaseCleanup.countDown()
            fixture.close()
        }
    }

    /**
     * Verifies caller close that claims first preserves its original silent-cancellation
     * semantics and drops a later native Closed callback.
     */
    @Test
    fun callerCloseClaimSuppressesLaterNativeTerminalEvent() {
        val fixture = Fixture()
        try {
            fixture.becomeReady()

            fixture.actor.close()
            assertTrue(waitUntil { fixture.transport.closeCalls.get() == 1 })
            fixture.transport.emitClosed(
                status = QuicNativeStatus.TRANSPORT_FAILURE,
                appCode = 0x1001,
            )

            assertNull(fixture.failed.get())
            assertNull(fixture.closed.get())
            assertEquals(1, fixture.transport.closeCalls.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies Host FIN fails closed while a Client request still awaits its correlated response.
     */
    @Test
    fun finWithUnansweredRequestFailsClosed() {
        val fixture = Fixture()
        try {
            fixture.becomeReady()
            assertEquals(
                3L,
                fixture.actor.sendGetHostInfoRequest(),
            )
            assertTrue(fixture.actor.finishControlStream())
            assertTrue(waitUntil { fixture.transport.sends.size == 3 })
            fixture.transport.emitData(122, ByteArray(0), fin = true)

            assertTrue(waitUntil { fixture.failed.get() != null })
            assertEquals(
                StreamingConnectionFailure.PROTOCOL_FAILED,
                requireNotNull(fixture.failed.get()).reason,
            )
            assertNull(fixture.closed.get())
            assertTrue(
                fixture.controlCodec.encodedReferences.single().all {
                    it == 0.toByte()
                },
            )
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies native submission and caller close share one lifecycle boundary: once an outbound
     * send has entered transport submission, close waits, then terminal cleanup clears its ledger.
     */
    @Test
    fun outboundSendSubmissionLinearizesBeforeConcurrentClose() {
        val fixture = Fixture()
        val sendEntered = java.util.concurrent.CountDownLatch(1)
        val allowSendReturn = java.util.concurrent.CountDownLatch(1)
        val closeStarted = java.util.concurrent.CountDownLatch(1)
        val closeReturned = java.util.concurrent.CountDownLatch(1)
        try {
            fixture.becomeReady()
            fixture.transport.sendAction = {
                sendEntered.countDown()
                allowSendReturn.await(5, TimeUnit.SECONDS)
            }
            assertEquals(
                3L,
                fixture.actor.sendGetHostInfoRequest(),
            )
            assertTrue(sendEntered.await(5, TimeUnit.SECONDS))
            val closer =
                Thread {
                    closeStarted.countDown()
                    fixture.actor.close()
                    closeReturned.countDown()
                }
            closer.start()
            assertTrue(closeStarted.await(5, TimeUnit.SECONDS))
            assertFalse(closeReturned.await(50, TimeUnit.MILLISECONDS))

            allowSendReturn.countDown()

            assertTrue(closeReturned.await(5, TimeUnit.SECONDS))
            closer.join(5_000)
            assertTrue(waitUntil { fixture.transport.closeCalls.get() == 1 })
            assertEquals(
                2L,
                fixture.transport.sends
                    .last()
                    .tag,
            )
            assertTrue(
                fixture.controlCodec.encodedReferences.single().all {
                    it == 0.toByte()
                },
            )
            assertNull(fixture.failed.get())
        } finally {
            allowSendReturn.countDown()
            fixture.close()
        }
    }

    @Test
    fun healthyStaticSessionRearmsAtTheEchoAndLiveMediaCannotMaskALaterControlStall() {
        val clock = java.util.concurrent.atomic.AtomicLong()
        val fixture = Fixture(monotonicNanos = clock::get)
        try {
            fixture.becomeDirectStreaming()
            fixture.runControlTimerAt(clock, 8)
            assertTrue(waitUntil { fixture.controlCodec.clientPings.size == 1 })
            fixture.emitNextDirectControlFrame(controlResponseFrame(2, fixture.controlCodec.clientPings.single(), ByteArray(0)))
            fixture.awaitActor()
            fixture.runControlTimerAt(clock, 16)
            assertTrue(waitUntil { fixture.controlCodec.clientPings.size == 2 })
            fixture.transport.emitVideoAccessUnit(byteArrayOf(1, 2), true, 1, 1)
            fixture.awaitActor()
            assertEquals(1, fixture.videoAccessUnits.size)
            fixture.runControlTimerAt(clock, 45)
            fixture.awaitActor()
            assertNull(fixture.failed.get())
            assertEquals(2, fixture.controlCodec.clientPings.size)
            fixture.runControlTimerAt(clock, 46)
            assertTrue(waitUntil { fixture.failed.get() != null })
            assertEquals(StreamingConnectionFailure.CONTROL_TIMED_OUT, fixture.failed.get()?.reason)
            assertEquals(1, fixture.transport.closeCalls.get())
        } finally {
            fixture.close()
        }
    }

    @Test
    fun idlePickerStopsProbingAndAStalledCatalogRequestTimesOutBeforeReady() {
        val clock = java.util.concurrent.atomic.AtomicLong()
        val fixture = Fixture(monotonicNanos = clock::get)
        try {
            fixture.becomeReady()
            assertTrue(fixture.scheduler.queue.none { !(it as java.util.concurrent.Future<*>).isCancelled })
            assertEquals(3L, fixture.actor.sendGetDisplayListRequest())
            assertTrue(waitUntil { fixture.transport.sends.size == 2 })
            fixture.controlCodec.displayCatalogSnapshot = DisplayCatalogSnapshot(3, 7, emptyList())
            fixture.emitNextDirectControlFrame(controlResponseFrame(0x0203, 3, byteArrayOf(9)))
            assertTrue(waitUntil { fixture.displayCatalogs.size == 1 })
            fixture.runControlTimerAt(clock, 8)
            fixture.awaitActor()
            assertTrue(fixture.scheduler.queue.none { !(it as java.util.concurrent.Future<*>).isCancelled })
            assertEquals(4L, fixture.actor.sendGetDisplayListRequest())
            assertTrue(waitUntil { fixture.transport.sends.size == 3 })
            fixture.runControlTimerAt(clock, 16)
            fixture.awaitActor()
            fixture.runControlTimerAt(clock, 46)
            assertTrue(waitUntil { fixture.failed.get() != null })
            assertEquals(StreamingConnectionFailure.CONTROL_TIMED_OUT, fixture.failed.get()?.reason)
            assertTrue(fixture.controlCodec.clientPings.isEmpty())
        } finally {
            fixture.close()
        }
    }

    @Test
    fun unansweredRequestDuringReconnectUsesItsOwnResponseAsTheProbe() {
        val clock = java.util.concurrent.atomic.AtomicLong()
        val fixture = Fixture(monotonicNanos = clock::get)
        try {
            fixture.advanceToSessionReadyResponse()
            fixture.runControlTimerAt(clock, 8)
            fixture.awaitActor()
            assertTrue(fixture.controlCodec.clientPings.isEmpty())
            fixture.runControlTimerAt(clock, 38)
            assertTrue(waitUntil { fixture.failed.get() != null })
            assertEquals(StreamingConnectionFailure.CONTROL_TIMED_OUT, fixture.failed.get()?.reason)
        } finally {
            fixture.close()
        }
    }

    @Test
    fun prolongedLocalControlBackpressureCannotPostponeReconnectIndefinitely() {
        val clock = java.util.concurrent.atomic.AtomicLong()
        val fixture = Fixture(monotonicNanos = clock::get)
        try {
            fixture.becomeDirectStreaming()
            fixture.transport.acceptSends.set(false)
            for (seconds in listOf(8L, 16L, 24L, 32L)) {
                fixture.runControlTimerAt(clock, seconds)
                fixture.awaitActor()
                fixture.awaitActor()
                assertNull(fixture.failed.get())
            }
            assertEquals(4, fixture.controlCodec.clientPings.size)
            fixture.runControlTimerAt(clock, 38)
            assertTrue(waitUntil { fixture.failed.get() != null })
            assertEquals(StreamingConnectionFailure.CONTROL_TIMED_OUT, fixture.failed.get()?.reason)
        } finally {
            fixture.close()
        }
    }

    @Test
    fun cancelledNativeWritesPreserveTheDefinitiveTransportOrAuthorizationCloseReason() {
        for ((status, code, reason) in listOf(
            Triple(QuicNativeStatus.TRANSPORT_FAILURE, 0L, StreamingConnectionFailure.TRANSPORT_CLOSED),
            Triple(QuicNativeStatus.SUCCESS, 0x1003L, StreamingConnectionFailure.CLIENT_PROOF_FAILED),
        )) {
            val fixture = Fixture()
            try {
                fixture.becomeDirectStreaming()
                assertNotNull(fixture.actor.sendGetHostInfoRequest())
                assertTrue(waitUntil { fixture.transport.sends.size == 4 })
                fixture.transport.emitSendComplete(fixture.transport.sends.last().tag, QuicNativeStatus.CANCELLED)
                fixture.awaitActor()
                assertNull(fixture.failed.get())
                fixture.transport.emitClosed(status, code)
                assertTrue(waitUntil { fixture.failed.get() != null })
                assertEquals(reason, fixture.failed.get()?.reason)
            } finally {
                fixture.close()
            }
        }
    }

    private class Fixture(
        responseHostId: ByteArray? = null,
        maximumControlPayload: Int = 65_536,
        timeoutMillis: Long = 1_000,
        connectionTimeoutMillis: Long = 1_000,
        actorQueueCapacity: Int = 32,
        offeredDisplayExtensions: Long = 0,
        clientCapabilityBits: Long = 0x7f,
        hostCapabilityBits: Long = 0x7f,
        observedAcl: Long = 0x7f,
        monotonicNanos: () -> Long = System::nanoTime,
        earlyTicketStore: EarlyAdmissionTicketStore =
            UnavailableEarlyAdmissionTicketStore,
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
                observedAcl,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY,
                null,
            )
        val transport = FakeTransport()
        val proofs = FakeProofScheduler()
        val codec =
            FakeAdmissionCodec(
                responseHostId ?: hostId,
                maximumControlPayload,
                clientCapabilityBits,
                hostCapabilityBits,
            )
        val ready = AtomicReference<StreamingConnectionEvent.Ready?>()
        val closed = AtomicReference<StreamingConnectionEvent.Closed?>()
        val failed = AtomicReference<StreamingConnectionEvent.Failed?>()
        val controlData = CopyOnWriteArrayList<StreamingConnectionEvent.ControlData>()
        val hostInfoUpdates = CopyOnWriteArrayList<StreamingConnectionEvent.HostInfoUpdated>()
        val displayCatalogs =
            CopyOnWriteArrayList<StreamingConnectionEvent.DisplayCatalogReceived>()
        val startSessionSuccesses =
            CopyOnWriteArrayList<StreamingConnectionEvent.StartSessionSucceeded>()
        val startSessionFailures =
            CopyOnWriteArrayList<StreamingConnectionEvent.StartSessionRequestFailed>()
        val sessionReadySuccesses =
            CopyOnWriteArrayList<StreamingConnectionEvent.SessionReadySucceeded>()
        val sessionReadyFailures =
            CopyOnWriteArrayList<StreamingConnectionEvent.SessionReadyRequestFailed>()
        val replacementPrepared =
            CopyOnWriteArrayList<StreamingConnectionEvent.SessionReplacementPrepared>()
        val replacementPrepareFailures =
            CopyOnWriteArrayList<StreamingConnectionEvent.SessionReplacementPrepareRequestFailed>()
        val replacementCommitted =
            CopyOnWriteArrayList<StreamingConnectionEvent.SessionReplacementCommitted>()
        val replacementCommitFailures =
            CopyOnWriteArrayList<StreamingConnectionEvent.SessionReplacementCommitRequestFailed>()
        val replacementCancelled =
            CopyOnWriteArrayList<StreamingConnectionEvent.SessionReplacementCancelled>()
        val replacementCancelFailures =
            CopyOnWriteArrayList<StreamingConnectionEvent.SessionReplacementCancelRequestFailed>()
        val replacementLocalFailures =
            CopyOnWriteArrayList<StreamingConnectionEvent.SessionReplacementFailedLocally>()
        val replacementExpirations =
            CopyOnWriteArrayList<StreamingConnectionEvent.SessionReplacementExpired>()
        val replacementInputReady =
            CopyOnWriteArrayList<StreamingConnectionEvent.SessionReplacementInputReady>()
        val requestIdrSuccesses =
            CopyOnWriteArrayList<StreamingConnectionEvent.RequestIdrSucceeded>()
        val requestIdrFailures =
            CopyOnWriteArrayList<StreamingConnectionEvent.RequestIdrRequestFailed>()
        val videoAccessUnits =
            CopyOnWriteArrayList<StreamingConnectionEvent.VideoAccessUnit>()
        val videoAccessUnitBytes = CopyOnWriteArrayList<ByteArray>()
        val audioPcmBlocks =
            CopyOnWriteArrayList<StreamingConnectionEvent.AudioPcmBlock>()
        val audioPcmBlockValues = CopyOnWriteArrayList<ShortArray>()
        val hostPingRequests = CopyOnWriteArrayList<StreamingConnectionEvent.HostPingRequest>()
        val events = CopyOnWriteArrayList<StreamingConnectionEvent>()
        val actorFatalFailure = AtomicReference<Throwable?>()
        val scheduler = ScheduledThreadPoolExecutor(1)
        val controlCodec = FakeControlCodec()
        val inputCodec = FakeDirectDisplayInputCodec()
        val persistedGeneration = AtomicReference<Long?>()
        val persistedAcl = AtomicReference<Long?>()
        val persistedVisibility = AtomicReference<Int?>()
        val readyAction = AtomicReference<(() -> Unit)?>(null)
        val readyActionCompleted =
            AtomicReference<java.util.concurrent.CountDownLatch?>(null)
        var nextDirectControlOffset = 122L
        val actor =
            StreamingQuicConnectionActor(
                "host.example",
                47989,
                binding,
                clientCapabilityBits,
                "Artemis/test".toByteArray(),
                proofs,
                {
                    events.add(it)
                    when (it) {
                        is StreamingConnectionEvent.Ready -> {
                            ready.set(it)
                        }

                        is StreamingConnectionEvent.CursorUpdated -> Unit

                        is StreamingConnectionEvent.ControlData -> {
                            controlData.add(it)
                        }

                        is StreamingConnectionEvent.HostInfoUpdated -> {
                            hostInfoUpdates.add(it)
                        }

                        is StreamingConnectionEvent.DisplayCatalogReceived -> {
                            displayCatalogs.add(it)
                        }

                        is StreamingConnectionEvent.DisplayCatalogRequestFailed -> {
                            Unit
                        }

                        is StreamingConnectionEvent.StartSessionSucceeded -> {
                            startSessionSuccesses.add(it)
                        }

                        is StreamingConnectionEvent.StartSessionRequestFailed -> {
                            startSessionFailures.add(it)
                        }

                        is StreamingConnectionEvent.SessionReadySucceeded -> {
                            sessionReadySuccesses.add(it)
                        }

                        is StreamingConnectionEvent.SessionReadyRequestFailed -> {
                            sessionReadyFailures.add(it)
                        }

                        is StreamingConnectionEvent.SessionReplacementPrepared -> {
                            replacementPrepared.add(it)
                        }

                        is StreamingConnectionEvent.SessionReplacementPrepareRequestFailed -> {
                            replacementPrepareFailures.add(it)
                        }

                        is StreamingConnectionEvent.SessionReplacementCommitted -> {
                            replacementCommitted.add(it)
                        }

                        is StreamingConnectionEvent.SessionReplacementCommitRequestFailed -> {
                            replacementCommitFailures.add(it)
                        }

                        is StreamingConnectionEvent.SessionReplacementCancelled -> {
                            replacementCancelled.add(it)
                        }

                        is StreamingConnectionEvent.SessionReplacementCancelRequestFailed -> {
                            replacementCancelFailures.add(it)
                        }

                        is StreamingConnectionEvent.SessionReplacementFailedLocally -> {
                            replacementLocalFailures.add(it)
                        }

                        is StreamingConnectionEvent.SessionReplacementExpired -> {
                            replacementExpirations.add(it)
                        }

                        is StreamingConnectionEvent.SessionReplacementInputReady -> {
                            replacementInputReady.add(it)
                        }

                        is StreamingConnectionEvent.RequestIdrSucceeded -> {
                            requestIdrSuccesses.add(it)
                        }

                        is StreamingConnectionEvent.RequestIdrRequestFailed -> {
                            requestIdrFailures.add(it)
                        }

                        is StreamingConnectionEvent.VideoAccessUnit -> {
                            videoAccessUnitBytes.add(it.copyAccessUnit())
                            videoAccessUnits.add(it)
                        }

                        is StreamingConnectionEvent.AudioPcmBlock -> {
                            audioPcmBlockValues.add(it.copyInterleavedPcm())
                            audioPcmBlocks.add(it)
                        }

                        is StreamingConnectionEvent.HostPingRequest -> {
                            hostPingRequests.add(it)
                        }

                        is StreamingConnectionEvent.Closed -> {
                            closed.set(it)
                        }

                        is StreamingConnectionEvent.Failed -> {
                            failed.set(it)
                        }
                    }
                    if (it is StreamingConnectionEvent.Ready) {
                        try {
                            readyAction.get()?.invoke()
                        } finally {
                            readyActionCompleted.get()?.countDown()
                        }
                    }
                },
                QuicTransportFactory {
                    transport.listener = it
                    transport
                },
                codec,
                controlCodec,
                inputCodec,
                authorizationUpdater =
                    ObservedAuthorizationUpdater {
                        updatedHostId,
                        generation,
                        acl,
                        visibility,
                        ->
                        assertArrayEquals(hostId, updatedHostId)
                        persistedGeneration.set(generation)
                        persistedAcl.set(acl)
                        persistedVisibility.set(visibility)
                        binding.withObservedAuthorization(
                            generation,
                            acl,
                            visibility,
                        )
                    },
                earlyTicketStore = earlyTicketStore,
                actorQueueCapacity = actorQueueCapacity,
                offeredDisplayExtensions = offeredDisplayExtensions,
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
                monotonicNanos = monotonicNanos,
            )

        fun runControlTimerAt(clock: java.util.concurrent.atomic.AtomicLong, seconds: Long) {
            clock.set(TimeUnit.SECONDS.toNanos(seconds))
            val timer = scheduler.queue.single { !(it as java.util.concurrent.Future<*>).isCancelled }
            assertTrue(scheduler.remove(timer))
            timer.run()
        }

        fun startThroughProof() {
            assertTrue(actor.start())
            assertTrue(waitUntil { transport.started.get() })
            transport.emitHandshake(hostIdentity)
            assertTrue(waitUntil { proofs.pending.get() != null })
            proofs.succeed(byteArrayOf(9, 8, 7))
            assertTrue(waitUntil { transport.lastSend.get() != null })
        }

        fun becomeReady() {
            startThroughProof()
            transport.emitData(0, ByteArray(122))
            assertTrue(waitUntil { ready.get() != null })
            readyActionCompleted.get()?.let {
                assertTrue(it.await(5, TimeUnit.SECONDS))
            }
        }

        fun advanceToSessionReadyResponse(selectedExtensions: Long? = null): SessionReadyRequest {
            becomeReady()
            var startId = 3L
            if (selectedExtensions != null) {
                assertEquals(startId, actor.sendGetDisplayListRequest())
                controlCodec.displayCatalogSnapshot = DisplayCatalogSnapshot(startId, 7, emptyList())
                val catalog = ByteBuffer.allocate(32).putShort(1).putShort(0).putInt(8).putLong(7)
                    .putShort(3).putShort(0).putInt(8).putLong(selectedExtensions).array()
                emitNextDirectControlFrame(controlResponseFrame(0x0204, startId, catalog))
                assertTrue(waitUntil { displayCatalogs.size == 1 })
                startId++
            }
            val response = startSessionResponse(correlationId = startId)
            controlCodec.startSessionResponse = response
            assertEquals(startId, actor.sendStartSessionRequest(startSessionRequest()))
            assertTrue(waitUntil { transport.sends.size == startId.toInt() - 1 })
            val startFrame = controlResponseFrame(0x0320, startId, byteArrayOf(9))
            emitNextDirectControlFrame(startFrame)
            assertTrue(waitUntil { startSessionSuccesses.size == 1 })
            val readyRequest =
                SessionReadyRequest(
                    response.copySessionId(),
                    response.sessionWireId,
                    response.mediaEpoch,
                    1_000,
                    960,
                    DEFAULT_MAXIMUM_ACCESS_UNIT_BYTES,
                )
            assertEquals(startId + 1, actor.sendSessionReadyRequest(readyRequest))
            assertTrue(waitUntil { transport.sends.size == startId.toInt() })
            return readyRequest
        }

        fun becomeDirectStreaming(selectedExtensions: Long? = null): SessionReadyRequest {
            val readyRequest = advanceToSessionReadyResponse(selectedExtensions)
            emitNextDirectControlFrame(
                controlResponseFrame(0x0321, if (selectedExtensions == null) 4 else 5, ByteArray(0)),
            )
            assertTrue(waitUntil { sessionReadySuccesses.size == 1 })
            return readyRequest
        }

        fun prepareReplacementFromStreaming(correlation: Long = 5L): Pair<StartSessionRequest, PrepareSessionReplacementResponse> {
            val successorRequest =
                startSessionRequest(
                    displaySeed = 81,
                    catalogRevision = 8,
                )
            val successor =
                startSessionResponse(
                    correlationId = correlation,
                    sessionSeed = 65,
                    sessionWireId = 0x0506_0708,
                )
            val response =
                PrepareSessionReplacementResponse(
                    correlationId = correlation,
                    replacementId = ByteArray(16) { (it + 97).toByte() },
                    successor = successor,
                    commitLifetimeMillis = 15_000,
                )
            controlCodec.replacementPrepareResponse = response
            assertEquals(correlation, actor.prepareSessionReplacement(successorRequest))
            assertTrue(waitUntil { transport.sends.size == correlation.toInt() - 1 })
            emitNextDirectControlFrame(
                controlResponseFrame(0x0324, correlation, byteArrayOf(9)),
            )
            assertTrue(waitUntil { replacementPrepared.size == 1 })
            return Pair(successorRequest, response)
        }

        fun replacementReadyRequest(preparation: PrepareSessionReplacementResponse): SessionReadyRequest =
            SessionReadyRequest(
                preparation.successor.copySessionId(),
                preparation.successor.sessionWireId,
                preparation.successor.mediaEpoch,
                1_000,
                960,
                DEFAULT_MAXIMUM_ACCESS_UNIT_BYTES,
            )

        fun emitNextDirectControlFrame(frame: ByteArray) {
            transport.emitData(nextDirectControlOffset, frame)
            nextDirectControlOffset += frame.size
        }

        fun awaitActor() {
            val barrier = java.util.concurrent.CountDownLatch(1)
            actorExecutor(actor).execute { barrier.countDown() }
            assertTrue(barrier.await(5, TimeUnit.SECONDS))
        }

        fun setReadyAction(action: () -> Unit) {
            check(ready.get() == null) {
                "READY action must be installed before admission completes"
            }
            readyActionCompleted.set(java.util.concurrent.CountDownLatch(1))
            readyAction.set(action)
        }

        fun close() {
            actor.close()
            scheduler.shutdownNow()
            scheduler.awaitTermination(5, TimeUnit.SECONDS)
        }
    }

    private class FakeTransport : QuicTransport {
        data class Send(
            val data: ByteArray,
            val fin: Boolean,
            val tag: Long,
        )

        override val generation: Long = 77
        lateinit var listener: QuicTransportListener
        val started = AtomicBoolean(false)
        val earlyStarted = AtomicBoolean(false)
        val earlyTicket = AtomicReference<ByteArray?>()
        val earlyHello = AtomicReference<ByteArray?>()
        val closeCalls = AtomicInteger()
        val promoteCalls = AtomicInteger()
        val videoConfigureCalls = AtomicInteger()
        val configuredVideo = AtomicReference<H264VideoReceiveConfig?>()
        val audioConfigureCalls = AtomicInteger()
        val audioResetCalls = AtomicInteger()
        val configuredAudio = AtomicReference<OpusAudioReceiveConfig?>()
        val preparedMediaConfigurations =
            CopyOnWriteArrayList<MediaReceiveGenerationConfig>()
        val promotedMediaWireIds = CopyOnWriteArrayList<Long>()
        val cancelledMediaWireIds = CopyOnWriteArrayList<Long>()
        val preparedVideo = AtomicReference<H264VideoReceiveConfig?>()
        val preparedAudio = AtomicReference<OpusAudioReceiveConfig?>()
        val inputConfigureCalls = AtomicInteger()
        val configuredInput = AtomicReference<DirectInputSendConfig?>()
        val inputReplacementPredecessors = CopyOnWriteArrayList<Long>()
        val replacementInputConfigurations = CopyOnWriteArrayList<DirectInputSendConfig>()
        val reliableInputFrames = CopyOnWriteArrayList<ByteArray>()
        val inputDatagrams = CopyOnWriteArrayList<ByteArray>()
        val reliableInputReferences = CopyOnWriteArrayList<ByteArray>()
        val inputDatagramReferences = CopyOnWriteArrayList<ByteArray>()
        val emittedVideoByteReferences = CopyOnWriteArrayList<ByteArray>()
        val emittedAudioPcmReferences = CopyOnWriteArrayList<ShortArray>()
        val lastSend = AtomicReference<ByteArray?>()
        val sends = CopyOnWriteArrayList<Send>()
        val lastCloseCode = AtomicReference<Long?>()
        var startAction: (() -> Unit)? = null
        var sendAction: (() -> Unit)? = null
        var configureVideoAction: (() -> Unit)? = null
        var configureAudioAction: (() -> Unit)? = null
        var sendFailure: Throwable? = null
        var closeFailure: Throwable? = null
        val acceptSends = AtomicBoolean(true)
        val acceptStart = AtomicBoolean(true)
        val acceptVideoConfiguration = AtomicBoolean(true)
        val acceptAudioConfiguration = AtomicBoolean(true)
        val acceptAudioReset = AtomicBoolean(true)
        val acceptInputConfiguration = AtomicBoolean(true)
        val acceptPreparedMediaConfiguration = AtomicBoolean(true)
        val acceptPreparedMediaPromotion = AtomicBoolean(true)
        val acceptPreparedMediaCancellation = AtomicBoolean(true)
        val inputReplacementTransition =
            AtomicReference(DirectInputSenderTransition.READY)
        val acceptReliableInput = AtomicBoolean(true)
        val acceptInputDatagram = AtomicBoolean(true)

        override fun start(config: QuicTransportConfig): Boolean {
            assertEquals("host.example", config.host)
            assertEquals(47989, config.port)
            started.set(true)
            startAction?.invoke()
            return acceptStart.get()
        }

        override fun startWithEarlyAdmission(
            config: QuicTransportConfig,
            attempt: QuicEarlyAdmissionAttempt,
        ): Boolean {
            assertEquals("host.example", config.host)
            assertEquals(47989, config.port)
            val ticketCopy = attempt.copyTicket()
            val helloCopy = attempt.copyEarlyHello()
            try {
                earlyTicket.set(ticketCopy.clone())
                earlyHello.set(helloCopy.clone())
            } finally {
                Arrays.fill(ticketCopy, 0.toByte())
                Arrays.fill(helloCopy, 0.toByte())
            }
            earlyStarted.set(true)
            started.set(true)
            startAction?.invoke()
            return acceptStart.get()
        }

        override fun sendStream0(
            data: ByteArray,
            fin: Boolean,
            tag: Long,
        ): Boolean {
            sendAction?.invoke()
            sendFailure?.let { throw it }
            if (!acceptSends.get()) {
                return false
            }
            lastSend.set(data.clone())
            sends.add(Send(data.clone(), fin, tag))
            return true
        }

        override fun promote(): Boolean {
            promoteCalls.incrementAndGet()
            return true
        }

        override fun installInitialMediaReceiveGeneration(config: MediaReceiveGenerationConfig): Boolean {
            configureVideoAction?.invoke()
            videoConfigureCalls.incrementAndGet()
            configuredVideo.set(config.video)
            if (!acceptVideoConfiguration.get()) {
                return false
            }
            config.audio?.let { audio ->
                configureAudioAction?.invoke()
                audioConfigureCalls.incrementAndGet()
                configuredAudio.set(audio)
                if (!acceptAudioConfiguration.get()) {
                    return false
                }
            }
            return true
        }

        override fun prepareMediaReceiveGeneration(config: MediaReceiveGenerationConfig): Boolean {
            if (!acceptPreparedMediaConfiguration.get()) {
                return false
            }
            preparedMediaConfigurations.add(config)
            preparedVideo.set(config.video)
            preparedAudio.set(config.audio)
            return true
        }

        override fun promotePreparedMediaReceiveGeneration(sessionWireId: Long): Boolean {
            if (!acceptPreparedMediaPromotion.get() ||
                preparedVideo.get()?.sessionWireId != sessionWireId
            ) {
                return false
            }
            promotedMediaWireIds.add(sessionWireId)
            configuredVideo.set(preparedVideo.getAndSet(null))
            configuredAudio.set(preparedAudio.getAndSet(null))
            return true
        }

        override fun cancelPreparedMediaReceiveGeneration(sessionWireId: Long): Boolean {
            if (!acceptPreparedMediaCancellation.get() ||
                preparedVideo.get()?.sessionWireId != sessionWireId
            ) {
                return false
            }
            cancelledMediaWireIds.add(sessionWireId)
            preparedVideo.set(null)
            preparedAudio.set(null)
            return true
        }

        override fun resetActiveMediaReceiveGeneration(sessionWireId: Long): Boolean {
            audioResetCalls.incrementAndGet()
            return acceptAudioReset.get()
        }

        override fun configureDirectInputSender(config: DirectInputSendConfig): Boolean {
            inputConfigureCalls.incrementAndGet()
            configuredInput.set(config)
            return acceptInputConfiguration.get()
        }

        override fun replaceDirectInputSender(
            predecessorSessionWireId: Long,
            config: DirectInputSendConfig,
        ): DirectInputSenderTransition {
            inputReplacementPredecessors.add(predecessorSessionWireId)
            replacementInputConfigurations.add(config)
            val transition = inputReplacementTransition.get()
            if (transition != DirectInputSenderTransition.REJECTED) {
                configuredInput.set(config)
            }
            return transition
        }

        override fun sendDirectInputReliable(frame: ByteArray): Boolean {
            reliableInputReferences.add(frame)
            reliableInputFrames.add(frame.clone())
            return acceptReliableInput.get()
        }

        override fun sendDirectInputDatagram(datagram: ByteArray): Boolean {
            inputDatagramReferences.add(datagram)
            inputDatagrams.add(datagram.clone())
            return acceptInputDatagram.get()
        }

        override fun sendDirectMicDatagram(datagram: ByteArray): Boolean = true

        override fun close(appCode: Long) {
            closeCalls.incrementAndGet()
            lastCloseCode.set(appCode)
            closeFailure?.let { throw it }
        }

        override fun close() {
            close(0x1000)
        }

        fun emitHandshake(
            pin: ByteArray,
            resumed: Boolean = false,
        ) {
            listener.onEvent(
                QuicTransportEvent.HandshakeComplete(
                    generation,
                    1,
                    ByteArray(32) { (it + 11).toByte() },
                    pin.clone(),
                    resumed,
                ),
            )
        }

        fun emitResumptionTicket(ticket: ByteArray) {
            val event =
                QuicTransportEvent.ResumptionTicket(
                    generation,
                    8_000,
                    ticket.clone(),
                )
            try {
                listener.onEvent(event)
            } finally {
                event.clear()
            }
        }

        fun emitSendComplete(
            tag: Long = 1,
            status: Int = QuicNativeStatus.SUCCESS,
        ) {
            listener.onEvent(
                QuicTransportEvent.Stream0SendComplete(
                    generation,
                    2,
                    tag,
                    status,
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

        fun emitCursor(bytes: ByteArray) {
            val event = QuicTransportEvent.CursorRecord(generation, 8_000, RemoteCursorUpdate.decodeRecord(bytes), bytes.size)
            try {
                listener.onEvent(event)
            } finally {
                event.clear()
            }
        }

        fun emitVideoAccessUnit(
            bytes: ByteArray,
            keyFrame: Boolean,
            frameId: Long,
            codecConfigurationGeneration: Long,
            sessionWireId: Long = requireNotNull(configuredVideo.get()).sessionWireId,
        ) {
            val ownedBytes = bytes.clone()
            emittedVideoByteReferences.add(ownedBytes)
            val event =
                QuicTransportEvent.VideoAccessUnit(
                    generation,
                    9_000 + frameId,
                    ownedBytes,
                    sessionWireId,
                    keyFrame,
                    frameId,
                    codecConfigurationGeneration,
                )
            try {
                listener.onEvent(event)
            } finally {
                event.clear()
            }
        }

        fun emitVideoRecoveryRequired(
            reason: QuicVideoRecoveryReason =
                QuicVideoRecoveryReason.REASSEMBLY_WINDOW_EXHAUSTED,
            sessionWireId: Long = requireNotNull(configuredVideo.get()).sessionWireId,
        ) {
            listener.onEvent(
                QuicTransportEvent.VideoRecoveryRequired(
                    generation,
                    9_999,
                    sessionWireId,
                    reason,
                ),
            )
        }

        fun emitAudioPcmBlock(
            interleavedPcm: ShortArray,
            firstPcmSampleIndex: Long,
            recoveredPacketCount: Int,
            concealedPacketCount: Int,
            sessionWireId: Long = requireNotNull(configuredAudio.get()).sessionWireId,
        ) {
            val ownedPcm = interleavedPcm.clone()
            emittedAudioPcmReferences.add(ownedPcm)
            val event =
                QuicTransportEvent.AudioPcmBlock(
                    generation,
                    10_000 + firstPcmSampleIndex,
                    ownedPcm,
                    sessionWireId,
                    firstPcmSampleIndex,
                    recoveredPacketCount,
                    concealedPacketCount,
                )
            try {
                listener.onEvent(event)
            } finally {
                event.clear()
            }
        }

        fun emitDirectInputSenderReady(sessionWireId: Long) {
            listener.onEvent(
                QuicTransportEvent.DirectInputSenderReady(
                    generation,
                    11_000,
                    sessionWireId,
                ),
            )
        }

        fun emitClosed(
            status: Int = QuicNativeStatus.SUCCESS,
            appCode: Long = 0x1000,
        ) {
            listener.onEvent(
                QuicTransportEvent.Closed(
                    generation,
                    9_999,
                    status,
                    appCode,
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
        var cancelGenerationAction: (() -> Unit)? = null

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
            cancelGenerationAction?.invoke()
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
        private val maximumControlPayload: Int,
        private val expectedClientCapabilityBits: Long,
        private val responseHostCapabilityBits: Long,
    ) : StreamingAdmissionCodec {
        val admissionHash = ByteArray(32) { (it + 5).toByte() }
        val admission = byteArrayOf(2, 4, 6, 8)
        val batch = byteArrayOf(1, 3, 5, 7, 9)
        val earlyHello = ByteArray(75) { (it + 17).toByte() }
        val proofOnlyBatch = byteArrayOf(11, 13, 15)
        val lastRequest = AtomicReference<StreamingAdmissionRequest>()
        val lastSoftwareVersionReference = AtomicReference(ByteArray(0))
        var prepareAction: ((ByteArray) -> Unit)? = null
        var decodeAction: (() -> Unit)? = null

        override fun prepare(
            capabilityBits: Long,
            softwareVersionUtf8: ByteArray,
        ): StreamingAdmissionRequest {
            assertEquals(expectedClientCapabilityBits, capabilityBits)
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

        override fun assembleEarlyHello(admissionRequest: ByteArray): ByteArray {
            assertArrayEquals(admission, admissionRequest)
            return earlyHello.clone()
        }

        override fun assembleProofAfterEarlyHello(
            scheme: CredentialScheme,
            proofPayload: ByteArray,
            admissionRequest: ByteArray,
        ): ByteArray {
            assertEquals(CredentialScheme.ECDSA_P256_SHA256, scheme)
            assertArrayEquals(byteArrayOf(9, 8, 7), proofPayload)
            assertArrayEquals(admission, admissionRequest)
            return proofOnlyBatch.clone()
        }

        override fun classifyResponseFirstEnvelope(responseEnvelope: ByteArray): StreamingAdmissionResponseOrder {
            assertEquals(24, responseEnvelope.size)
            return if (responseEnvelope[0] == 1.toByte()) {
                StreamingAdmissionResponseOrder.HELLO_FIRST
            } else {
                StreamingAdmissionResponseOrder.PROOF_FIRST
            }
        }

        override fun decodeResponse(responseBytes: ByteArray): StreamingAdmissionResponse {
            assertEquals(122, responseBytes.size)
            decodeAction?.invoke()
            return StreamingAdmissionResponse(
                responseHostCapabilityBits,
                responseHostId,
                maximumControlPayload,
                16777216,
            )
        }
    }

    private class FakeDirectDisplayInputCodec : DirectDisplayInputCodec {
        data class Call(
            val inputSequence: Long,
            val phase: DirectDisplayTouchPhase,
            val sessionWireId: Long?,
            val contact: DirectDisplayTouchContact,
        )

        data class KeyCall(
            val inputSequence: Long,
            val update: DirectDisplayKeyUpdate,
        )

        data class ScrollCall(
            val inputSequence: Long,
            val update: DirectDisplayPointerUpdate.Scroll,
        )

        data class PointerMoveCall(
            val sessionWireId: Long,
            val inputSequence: Long,
            val position: DirectDisplayPointerPosition,
        )

        data class PointerButtonCall(
            val inputSequence: Long,
            val update: DirectDisplayPointerUpdate.Button,
        )

        val calls = CopyOnWriteArrayList<Call>()
        val keyCalls = CopyOnWriteArrayList<KeyCall>()
        val scrollCalls = CopyOnWriteArrayList<ScrollCall>()
        val viewDeltaCalls = CopyOnWriteArrayList<Pair<Long, DirectDisplayPointerUpdate.ViewDelta>>()
        val deltaCalls = CopyOnWriteArrayList<Pair<Long, DirectDisplayPointerUpdate.Delta>>()
        val pointerMoveCalls = CopyOnWriteArrayList<PointerMoveCall>()
        val pointerButtonCalls = CopyOnWriteArrayList<PointerButtonCall>()
        val encodedReferences = CopyOnWriteArrayList<ByteArray>()

        override fun encodeReliableKeyEdge(
            inputSequence: Long,
            update: DirectDisplayKeyUpdate,
        ): ByteArray {
            keyCalls.add(KeyCall(inputSequence, update))
            return ByteArray(62) { 0x49 }.also(encodedReferences::add)
        }

        override fun encodePointerMoveDatagram(
            sessionWireId: Long,
            inputSequence: Long,
            position: DirectDisplayPointerPosition,
        ): ByteArray {
            pointerMoveCalls.add(PointerMoveCall(sessionWireId, inputSequence, position))
            return ByteArray(28) { 0x27 }.also(encodedReferences::add)
        }

        override fun encodePointerDelta(inputSequence: Long, update: DirectDisplayPointerUpdate.Delta): ByteArray {
            deltaCalls.add(inputSequence to update)
            return ByteArray(62) { 0x44 }.also(encodedReferences::add)
        }

        override fun encodeViewPointerDelta(inputSequence: Long, update: DirectDisplayPointerUpdate.ViewDelta): ByteArray {
            viewDeltaCalls.add(inputSequence to update)
            return ByteArray(62) { 0x56 }.also(encodedReferences::add)
        }

        override fun encodeReliablePointerButton(
            inputSequence: Long,
            update: DirectDisplayPointerUpdate.Button,
        ): ByteArray {
            pointerButtonCalls.add(PointerButtonCall(inputSequence, update))
            return ByteArray(61) { 0x42 }.also(encodedReferences::add)
        }

        override fun encodeReliablePointerScroll(
            inputSequence: Long,
            update: DirectDisplayPointerUpdate.Scroll,
        ): ByteArray {
            scrollCalls.add(ScrollCall(inputSequence, update))
            return ByteArray(58) { 0x38 }.also(encodedReferences::add)
        }

        override fun encodeReliableTouchEdge(
            inputSequence: Long,
            update: DirectDisplayTouchUpdate,
        ): ByteArray {
            calls.add(
                Call(
                    inputSequence,
                    update.phase,
                    null,
                    update.contact,
                ),
            )
            return ByteArray(72) { 0x5a }.also(encodedReferences::add)
        }

        override fun encodeTouchMoveDatagram(
            sessionWireId: Long,
            inputSequence: Long,
            contact: DirectDisplayTouchContact,
        ): ByteArray {
            calls.add(
                Call(
                    inputSequence,
                    DirectDisplayTouchPhase.MOVE,
                    sessionWireId,
                    contact,
                ),
            )
            return ByteArray(40) { 0x6b }.also(encodedReferences::add)
        }
    }

    private class FakeControlCodec : StreamingControlCodec {
        val clientPings = CopyOnWriteArrayList<Long>()
        override fun encodePingRequest(correlationId: Long): ByteArray {
            clientPings.add(correlationId)
            return ByteArray(24)
        }
        val encodedReferences = CopyOnWriteArrayList<ByteArray>()
        val pingTokens = CopyOnWriteArrayList<ByteArray>()
        val startSessionRequests = CopyOnWriteArrayList<StartSessionRequest>()
        val sessionReadyRequests = CopyOnWriteArrayList<SessionReadyRequest>()
        val replacementPrepareRequests =
            CopyOnWriteArrayList<PrepareSessionReplacementRequest>()
        val replacementCommitRequests =
            CopyOnWriteArrayList<CommitSessionReplacementRequest>()
        val replacementCancelRequests =
            CopyOnWriteArrayList<CancelSessionReplacementRequest>()
        val requestIdrRequests = CopyOnWriteArrayList<RequestIdrRequest>()
        val requestIdrCorrelations = CopyOnWriteArrayList<Long>()
        val requestCalls = AtomicInteger()
        val displayListRequestCalls = AtomicInteger()
        val pingCalls = AtomicInteger()
        val startSessionRequestCalls = AtomicInteger()
        val sessionReadyRequestCalls = AtomicInteger()
        val replacementPrepareRequestCalls = AtomicInteger()
        val replacementCommitRequestCalls = AtomicInteger()
        val replacementCancelRequestCalls = AtomicInteger()
        val requestIdrRequestCalls = AtomicInteger()
        var requestFrameSizeOverride: Int? = null
        var pingFrameSizeOverride: Int? = null
        var requestAction: ((Long) -> Unit)? = null
        var pingAction: ((Long) -> Unit)? = null
        var hostInfoResponse: HostInfoResponse? = null
        var displayCatalogSnapshot: DisplayCatalogSnapshot? = null
        var startSessionResponse: StartSessionResponse? = null
        var replacementPrepareResponse: PrepareSessionReplacementResponse? = null
        var requestIdrSelectedRepair = QuicVideoRepair.IDR

        override fun encodeGetHostInfoRequest(correlationId: Long): ByteArray {
            requestCalls.incrementAndGet()
            require(correlationId >= 3)
            requestAction?.invoke(correlationId)
            val encoded =
                requestFrameSizeOverride?.let { ByteArray(it) { 0x5a } }
                    ?: ByteArray(24)
            return encoded.also {
                encodedReferences.add(it)
            }
        }

        override fun encodeGetDisplayListRequest(correlationId: Long): ByteArray {
            displayListRequestCalls.incrementAndGet()
            require(correlationId >= 3)
            return ByteArray(24).also {
                encodedReferences.add(it)
            }
        }

        override fun encodePingResponse(
            correlationId: Long,
            token: ByteArray,
        ): ByteArray {
            pingCalls.incrementAndGet()
            require(correlationId != 0L && token.size <= 32)
            pingAction?.invoke(correlationId)
            pingTokens.add(token.clone())
            val payload =
                if (token.isEmpty()) {
                    ByteArray(0)
                } else {
                    ByteArray(8) + token
                }
            val encoded =
                pingFrameSizeOverride?.let { ByteArray(it) { 0x6b } }
                    ?: (ByteArray(24) + payload)
            return encoded.also {
                encodedReferences.add(it)
            }
        }

        override fun encodeStartSessionRequest(
            correlationId: Long,
            request: StartSessionRequest,
        ): ByteArray {
            startSessionRequestCalls.incrementAndGet()
            require(correlationId >= 3)
            startSessionRequests.add(request)
            return ByteArray(24).also {
                encodedReferences.add(it)
            }
        }

        override fun encodeSessionReadyRequest(
            correlationId: Long,
            request: SessionReadyRequest,
        ): ByteArray {
            sessionReadyRequestCalls.incrementAndGet()
            require(correlationId >= 3)
            sessionReadyRequests.add(request)
            return ByteArray(24).also {
                encodedReferences.add(it)
            }
        }

        override fun encodePrepareSessionReplacementRequest(
            correlationId: Long,
            request: PrepareSessionReplacementRequest,
        ): ByteArray {
            replacementPrepareRequestCalls.incrementAndGet()
            require(correlationId >= 3)
            replacementPrepareRequests.add(request)
            return ByteArray(24).also {
                encodedReferences.add(it)
            }
        }

        override fun decodePrepareSessionReplacementResponse(responseFrame: ByteArray): PrepareSessionReplacementResponse {
            require(responseFrame.size >= 24)
            return requireNotNull(replacementPrepareResponse) {
                "Fake replacement preparation response is unavailable"
            }
        }

        override fun encodeCommitSessionReplacementRequest(
            correlationId: Long,
            request: CommitSessionReplacementRequest,
        ): ByteArray {
            replacementCommitRequestCalls.incrementAndGet()
            require(correlationId >= 3)
            replacementCommitRequests.add(request)
            return ByteArray(24).also {
                encodedReferences.add(it)
            }
        }

        override fun encodeCancelSessionReplacementRequest(
            correlationId: Long,
            request: CancelSessionReplacementRequest,
        ): ByteArray {
            replacementCancelRequestCalls.incrementAndGet()
            require(correlationId >= 3)
            replacementCancelRequests.add(request)
            return ByteArray(24).also {
                encodedReferences.add(it)
            }
        }

        override fun encodeRequestIdrRequest(
            correlationId: Long,
            request: RequestIdrRequest,
        ): ByteArray {
            requestIdrRequestCalls.incrementAndGet()
            require(correlationId >= 3)
            requestIdrRequests.add(request)
            requestIdrCorrelations.add(correlationId)
            return ByteArray(24).also {
                encodedReferences.add(it)
            }
        }

        override fun decodeHostInfoResponse(responseFrame: ByteArray): HostInfoResponse {
            require(responseFrame.size >= 24)
            return requireNotNull(hostInfoResponse) {
                "Fake GET_HOST_INFO response is unavailable"
            }
        }

        override fun decodeGetDisplayListResponse(responseFrame: ByteArray): DisplayCatalogSnapshot {
            require(responseFrame.size >= 24)
            return requireNotNull(displayCatalogSnapshot) {
                "Fake GET_DISPLAY_LIST response is unavailable"
            }
        }

        override fun decodeStartSessionResponse(responseFrame: ByteArray): StartSessionResponse {
            require(responseFrame.size >= 24)
            return requireNotNull(startSessionResponse) {
                "Fake START_SESSION response is unavailable"
            }
        }

        override fun decodeRequestIdrResponse(responseFrame: ByteArray): RequestIdrResponse {
            require(responseFrame.size >= 24)
            val correlationId =
                ByteBuffer
                    .wrap(responseFrame)
                    .order(ByteOrder.BIG_ENDIAN)
                    .getLong(16)
            return RequestIdrResponse(
                correlationId,
                requestIdrSelectedRepair,
            )
        }
    }

    /**
     * Fatal test signal with stable instance identity across multiple cancellation hooks.
     */
    private class TestVirtualMachineError : VirtualMachineError()

    private companion object {
        const val DEFAULT_MAXIMUM_ACCESS_UNIT_BYTES = 8 * 1024 * 1024

        fun directTouchUpdate(
            phase: DirectDisplayTouchPhase,
            contactId: Long = 17,
        ): DirectDisplayTouchUpdate {
            val contact =
                if (phase == DirectDisplayTouchPhase.CANCEL) {
                    DirectDisplayTouchContact.cancelled(contactId)
                } else {
                    DirectDisplayTouchContact(
                        contactId = contactId,
                        normalizedX = 12_345,
                        normalizedY = 23_456,
                        normalizedPressure = 34_567,
                        normalizedMajor = 4_096,
                        normalizedMinor = 2_048,
                        rotationCentidegrees = -4_500,
                    )
                }
            return DirectDisplayTouchUpdate(phase, contact)
        }

        fun startSessionRequest(
            displaySeed: Int = 1,
            catalogRevision: Long = 7,
        ): StartSessionRequest =
            StartSessionRequest(
                ByteArray(16) { (it + displaySeed).toByte() },
                catalogRevision,
                1_920,
                1_080,
                60,
                1,
                20_000,
                listOf(QuicVideoCodec.H264),
                QuicVideoDynamicRange.SDR,
                QuicVideoChroma.YUV420,
            )

        fun acceptedVideo(
            codec: QuicVideoCodec = QuicVideoCodec.H264,
            bitrateKbps: Long = 20_000,
        ): AcceptedVideoConfiguration =
            AcceptedVideoConfiguration(
                codec,
                100,
                8,
                QuicVideoChroma.YUV420,
                QuicVideoDynamicRange.SDR,
                1_920,
                1_080,
                60,
                1,
                bitrateKbps,
                0,
                1,
                0,
                0,
            )

        fun startSessionResponse(
            correlationId: Long,
            video: AcceptedVideoConfiguration = acceptedVideo(),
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
                video,
            )

        fun controlResponseFrame(
            messageType: Int,
            correlationId: Long,
            payload: ByteArray,
        ): ByteArray =
            controlFrame(
                messageType = messageType,
                flags = 1,
                correlationId = correlationId,
                payload = payload,
            )

        fun pingRequestFrame(
            correlationId: Long,
            token: ByteArray,
        ): ByteArray {
            val payload =
                if (token.isEmpty()) {
                    ByteArray(0)
                } else {
                    ByteBuffer
                        .allocate(8 + token.size)
                        .order(ByteOrder.BIG_ENDIAN)
                        .putShort(1)
                        .putShort(0)
                        .putInt(token.size)
                        .put(token)
                        .array()
                }
            return controlFrame(
                messageType = 0x0002,
                flags = 0,
                correlationId = correlationId,
                payload = payload,
            )
        }

        fun controlFrame(
            messageType: Int,
            flags: Int,
            correlationId: Long,
            payload: ByteArray,
            status: Int = 0,
        ): ByteArray =
            ByteBuffer
                .allocate(24 + payload.size)
                .order(ByteOrder.BIG_ENDIAN)
                .putInt(0x53514d31)
                .putShort(messageType.toShort())
                .putShort(flags.toShort())
                .putInt(payload.size)
                .putInt(status)
                .putLong(correlationId)
                .put(payload)
                .array()

        fun actorExecutor(actor: StreamingQuicConnectionActor): Executor =
            actor.javaClass.getDeclaredField("executor").run {
                isAccessible = true
                get(actor) as Executor
            }

        /** Return the actor-owned pending ticket solely to verify terminal zeroization. */
        fun pendingTicketReference(actor: StreamingQuicConnectionActor): ByteArray =
            actor.javaClass.getDeclaredField("pendingResumptionTicket").run {
                isAccessible = true
                get(actor) as ByteArray
            }

        fun setPrivateLong(
            target: Any,
            fieldName: String,
            value: Long,
        ) {
            target.javaClass.getDeclaredField(fieldName).apply {
                isAccessible = true
                setLong(target, value)
            }
        }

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
