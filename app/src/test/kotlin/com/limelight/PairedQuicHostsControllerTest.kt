package com.limelight

import com.limelight.nvstream.jni.ProtocolV1Bridge
import com.limelight.nvstream.quic.PairedHostEndpoint
import com.limelight.nvstream.quic.StreamingConnectionFailure
import com.limelight.nvstream.quic.StreamingSessionEvent
import com.limelight.nvstream.quic.StreamingSessionHandle
import com.limelight.nvstream.quic.StreamingSessionListener
import com.limelight.nvstream.quic.StreamingSessionSnapshot
import com.limelight.nvstream.quic.StreamingSessionStartResult
import com.limelight.nvstream.quic.StreamingSessionState
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * Exercises paired Host presentation, READY/PING races, failure mapping, and handle ownership.
 */
class PairedQuicHostsControllerTest {
    /**
     * Verifies refresh publishes only canonical non-sensitive endpoint presentation values.
     */
    @Test
    fun refreshBuildsCanonicalEndpointModels() {
        val secondHostId = HOST_ID.clone().also { it[15] = 17 }
        val gateway =
            FakeGateway(
                mutableListOf(
                    PairedHostEndpoint(HOST_ID, "FIRST.EXAMPLE", 47989),
                    PairedHostEndpoint(secondHostId, "[2001:DB8::5]", 48000),
                ),
            )
        val models = ArrayList<PairedQuicHostsModel>()
        val controller = PairedQuicHostsController(gateway, models::add)
        try {
            controller.refresh()

            assertFalse(models.last().loadFailed)
            assertEquals(2, models.last().hosts.size)
            assertEquals(HOST_ID_TEXT, models.last().hosts[0].hostId)
            assertEquals("first.example", models.last().hosts[0].routeHost)
            assertEquals(47989, models.last().hosts[0].quicPort)
            assertEquals(
                PairedQuicHostConnectionState.NOT_TESTED,
                models.last().hosts[0].connectionState,
            )
            assertEquals(
                "01020304-0506-0708-090a-0b0c0d0e0f11",
                models.last().hosts[1].hostId,
            )
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies READY queues one exact empty PING and reports only local send acceptance.
     */
    @Test
    fun readyQueuesOneCanonicalEmptyPing() {
        val handle = FakeHandle(correlationId = 41L)
        val gateway = FakeGateway(startResult = StreamingSessionStartResult.Started(handle))
        val models = ArrayList<PairedQuicHostsModel>()
        val controller = PairedQuicHostsController(gateway, models::add)
        try {
            controller.refresh()
            assertTrue(controller.testSecureConnection(HOST_ID_TEXT))
            assertEquals(
                PairedQuicHostConnectionState.STARTING,
                models.last().hosts.single().connectionState,
            )
            assertArrayEquals(HOST_ID, gateway.capturedHostId)
            assertTrue(gateway.retainedHostIdArgument.all { it == 0.toByte() })

            gateway.emit(StreamingSessionState.READY)
            gateway.emit(StreamingSessionState.READY)

            assertEquals(1, handle.sendCalls.get())
            assertEquals(ProtocolV1Bridge.MESSAGE_PING, handle.lastMessageType)
            assertArrayEquals(ByteArray(0), handle.lastPayload)
            val ready = models.last().hosts.single()
            assertEquals(PairedQuicHostConnectionState.READY, ready.connectionState)
            assertEquals(PairedQuicHostPingState.ACCEPTED_LOCALLY, ready.pingState)
            assertEquals(41L, ready.pingCorrelationId)
            assertNull(ready.failure)
        } finally {
            controller.close()
        }
        assertEquals(1, handle.closeCalls.get())
    }

    /**
     * Verifies synchronous READY publication before Started returns still sends exactly one probe.
     */
    @Test
    fun synchronousReadyBeforeHandleReturnStillQueuesPing() {
        val handle = FakeHandle(correlationId = null)
        val gateway =
            FakeGateway(
                startResult = StreamingSessionStartResult.Started(handle),
                stateBeforeStartReturn = StreamingSessionState.READY,
            )
        val models = ArrayList<PairedQuicHostsModel>()
        val controller = PairedQuicHostsController(gateway, models::add)
        try {
            controller.refresh()
            controller.testSecureConnection(HOST_ID_TEXT)

            assertEquals(1, handle.sendCalls.get())
            val ready = models.last().hosts.single()
            assertEquals(PairedQuicHostConnectionState.READY, ready.connectionState)
            assertEquals(PairedQuicHostPingState.REJECTED_LOCALLY, ready.pingState)
            assertNull(ready.pingCorrelationId)
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies every synchronous runtime disposition maps to a stable FAILED model.
     */
    @Test
    fun startDispositionsMapToFailedModels() {
        val dispositions =
            listOf(
                StreamingSessionStartResult.UnknownHost to
                    PairedQuicHostFailure.UNKNOWN_HOST,
                StreamingSessionStartResult.AlreadyActive to
                    PairedQuicHostFailure.ALREADY_ACTIVE,
                StreamingSessionStartResult.AtCapacity to
                    PairedQuicHostFailure.AT_CAPACITY,
                StreamingSessionStartResult.FailedToStart to
                    PairedQuicHostFailure.FAILED_TO_START,
            )
        for ((result, expectedFailure) in dispositions) {
            val models = ArrayList<PairedQuicHostsModel>()
            val controller =
                PairedQuicHostsController(
                    FakeGateway(startResult = result),
                    models::add,
                )
            try {
                controller.refresh()
                controller.testSecureConnection(HOST_ID_TEXT)

                val failed = models.last().hosts.single()
                assertEquals(PairedQuicHostConnectionState.FAILED, failed.connectionState)
                assertEquals(expectedFailure, failed.failure)
                assertEquals(PairedQuicHostPingState.NOT_SENT, failed.pingState)
            } finally {
                controller.close()
            }
        }
    }

    /**
     * Verifies sanitized actor failure and unexpected close are never displayed as READY.
     */
    @Test
    fun terminalEventsPublishStableFailures() {
        val handle = FakeHandle(correlationId = 7L)
        val gateway = FakeGateway(startResult = StreamingSessionStartResult.Started(handle))
        val models = ArrayList<PairedQuicHostsModel>()
        val controller = PairedQuicHostsController(gateway, models::add)
        try {
            controller.refresh()
            controller.testSecureConnection(HOST_ID_TEXT)
            gateway.emit(
                StreamingSessionState.FAILED,
                StreamingConnectionFailure.HANDSHAKE_FAILED,
            )
            var failed = models.last().hosts.single()
            assertEquals(PairedQuicHostFailure.SESSION_FAILED, failed.failure)
            assertEquals(
                StreamingConnectionFailure.HANDSHAKE_FAILED,
                failed.transportFailure,
            )

            controller.testSecureConnection(HOST_ID_TEXT)
            gateway.emit(StreamingSessionState.CLOSED)
            failed = models.last().hosts.single()
            assertEquals(PairedQuicHostConnectionState.FAILED, failed.connectionState)
            assertEquals(PairedQuicHostFailure.SESSION_CLOSED, failed.failure)
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies stop closes the handle, resets presentation, and ignores stale READY callbacks.
     */
    @Test
    fun stopClosesHandleAndInvalidatesCallbacks() {
        val handle = FakeHandle(correlationId = 5L)
        val gateway = FakeGateway(startResult = StreamingSessionStartResult.Started(handle))
        val models = ArrayList<PairedQuicHostsModel>()
        val controller = PairedQuicHostsController(gateway, models::add)
        try {
            controller.refresh()
            controller.testSecureConnection(HOST_ID_TEXT)
            controller.stop()

            assertEquals(1, handle.closeCalls.get())
            assertEquals(
                PairedQuicHostConnectionState.NOT_TESTED,
                models.last().hosts.single().connectionState,
            )
            gateway.emit(StreamingSessionState.READY)
            assertEquals(0, handle.sendCalls.get())
            assertEquals(
                PairedQuicHostConnectionState.NOT_TESTED,
                models.last().hosts.single().connectionState,
            )
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies a refresh reclaims a handle started while its directory read was outside the lock.
     */
    @Test
    fun refreshClosesHandleStartedDuringBlockedDirectoryRead() {
        val directoryReadStarted = CountDownLatch(1)
        val releaseDirectoryRead = CountDownLatch(1)
        val handle = FakeHandle(correlationId = 5L)
        val gateway = FakeGateway(startResult = StreamingSessionStartResult.Started(handle))
        gateway.listResult = { call ->
            when (call) {
                1 -> listOf(PairedHostEndpoint(HOST_ID, "initial.example", 47989))
                2 -> {
                    directoryReadStarted.countDown()
                    check(releaseDirectoryRead.await(5, TimeUnit.SECONDS)) {
                        "Timed out releasing the blocked directory read"
                    }
                    listOf(PairedHostEndpoint(HOST_ID, "refreshed.example", 47989))
                }
                else -> error("Unexpected directory read $call")
            }
        }
        val models = ArrayList<PairedQuicHostsModel>()
        val controller = PairedQuicHostsController(gateway, models::add)
        val refreshFailure = AtomicReference<Throwable?>()
        val refreshThread =
            Thread(
                {
                    try {
                        controller.refresh()
                    } catch (failure: Throwable) {
                        refreshFailure.set(failure)
                    }
                },
                "paired-quic-handle-refresh-test",
            )
        try {
            controller.refresh()
            refreshThread.start()
            try {
                assertTrue(
                    "Refresh did not enter its blocking directory read",
                    directoryReadStarted.await(5, TimeUnit.SECONDS),
                )
                assertTrue(controller.testSecureConnection(HOST_ID_TEXT))
                assertEquals(0, handle.closeCalls.get())
            } finally {
                releaseDirectoryRead.countDown()
                refreshThread.join(5_000)
            }

            assertFalse("Refresh thread did not finish", refreshThread.isAlive)
            refreshFailure.get()?.let {
                throw AssertionError("Concurrent refresh failed", it)
            }
            assertEquals(1, handle.closeCalls.get())
            val refreshed = controller.model.hosts.single()
            assertEquals("refreshed.example", refreshed.routeHost)
            assertEquals(
                PairedQuicHostConnectionState.NOT_TESTED,
                refreshed.connectionState,
            )
        } finally {
            releaseDirectoryRead.countDown()
            controller.close()
        }
    }

    /**
     * Verifies an older blocked refresh cannot replace or republish a newer directory result.
     */
    @Test
    fun newerRefreshSupersedesOlderBlockedResult() {
        val staleReadStarted = CountDownLatch(1)
        val releaseStaleRead = CountDownLatch(1)
        val gateway = FakeGateway()
        gateway.listResult = { call ->
            when (call) {
                1 -> listOf(PairedHostEndpoint(HOST_ID, "initial.example", 47989))
                2 -> {
                    staleReadStarted.countDown()
                    check(releaseStaleRead.await(5, TimeUnit.SECONDS)) {
                        "Timed out releasing the stale directory read"
                    }
                    listOf(PairedHostEndpoint(HOST_ID, "stale.example", 47989))
                }
                3 -> listOf(PairedHostEndpoint(HOST_ID, "fresh.example", 47989))
                else -> error("Unexpected directory read $call")
            }
        }
        val models = ArrayList<PairedQuicHostsModel>()
        val controller = PairedQuicHostsController(gateway, models::add)
        val staleFailure = AtomicReference<Throwable?>()
        val staleThread =
            Thread(
                {
                    try {
                        controller.refresh()
                    } catch (failure: Throwable) {
                        staleFailure.set(failure)
                    }
                },
                "paired-quic-stale-refresh-test",
            )
        try {
            controller.refresh()
            staleThread.start()
            try {
                assertTrue(
                    "Older refresh did not enter its blocking directory read",
                    staleReadStarted.await(5, TimeUnit.SECONDS),
                )
                controller.refresh()
                assertEquals("fresh.example", controller.model.hosts.single().routeHost)
            } finally {
                releaseStaleRead.countDown()
                staleThread.join(5_000)
            }

            assertFalse("Older refresh thread did not finish", staleThread.isAlive)
            staleFailure.get()?.let {
                throw AssertionError("Older concurrent refresh failed", it)
            }
            assertEquals(3, gateway.listCalls.get())
            assertEquals("fresh.example", controller.model.hosts.single().routeHost)
            assertEquals("fresh.example", models.last().hosts.single().routeHost)
        } finally {
            releaseStaleRead.countDown()
            controller.close()
        }
    }

    /**
     * Verifies endpoint directory failure and unknown row actions fail without network work.
     */
    @Test
    fun loadFailureAndUnknownRowAreContained() {
        val gateway = FakeGateway()
        gateway.failListing = true
        val models = ArrayList<PairedQuicHostsModel>()
        val controller = PairedQuicHostsController(gateway, models::add)
        try {
            controller.refresh()

            assertTrue(models.last().loadFailed)
            assertTrue(models.last().hosts.isEmpty())
            assertFalse(controller.testSecureConnection(HOST_ID_TEXT))
            assertEquals(0, gateway.startCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Deterministic gateway that can publish a state before or after returning a start result.
     *
     * @param endpoints Mutable endpoint result.
     * @param startResult Runtime start disposition.
     * @param stateBeforeStartReturn Optional synchronous state callback.
     */
    private class FakeGateway(
        private val endpoints: MutableList<PairedHostEndpoint> =
            mutableListOf(PairedHostEndpoint(HOST_ID, "host.example", 47989)),
        var startResult: StreamingSessionStartResult =
            StreamingSessionStartResult.FailedToStart,
        private val stateBeforeStartReturn: StreamingSessionState? = null,
    ) : PairedQuicHostsGateway {
        var failListing = false
        var capturedHostId = ByteArray(0)
        var retainedHostIdArgument = ByteArray(0)
        var listener: StreamingSessionListener? = null
        var listResult: ((Int) -> List<PairedHostEndpoint>)? = null
        val listCalls = AtomicInteger()
        val startCalls = AtomicInteger()

        override fun listPairedHostEndpoints(): List<PairedHostEndpoint> {
            val call = listCalls.incrementAndGet()
            if (failListing) {
                throw IllegalStateException("directory unavailable")
            }
            return listResult?.invoke(call) ?: endpoints
        }

        override fun startStreamingSessionForPairedHost(
            hostId: ByteArray,
            listener: StreamingSessionListener,
        ): StreamingSessionStartResult {
            startCalls.incrementAndGet()
            capturedHostId = hostId.clone()
            retainedHostIdArgument = hostId
            this.listener = listener
            stateBeforeStartReturn?.let {
                emit(it)
            }
            return startResult
        }

        fun emit(
            state: StreamingSessionState,
            failure: StreamingConnectionFailure? = null,
        ) {
            listener?.onEvent(
                StreamingSessionEvent.StateChanged(
                    StreamingSessionSnapshot(
                        HOST_ID_TEXT,
                        state,
                        null,
                        null,
                        failure,
                    ),
                ),
            )
        }
    }

    /**
     * Caller handle that records canonical request bytes and close ownership.
     *
     * @param correlationId Local request acceptance result.
     */
    private class FakeHandle(
        private val correlationId: Long?,
    ) : StreamingSessionHandle {
        override val snapshot =
            StreamingSessionSnapshot(
                HOST_ID_TEXT,
                StreamingSessionState.STARTING,
                null,
                null,
                null,
            )
        val sendCalls = AtomicInteger()
        val closeCalls = AtomicInteger()
        var lastMessageType = -1
        var lastPayload = ByteArray(0)

        override fun sendControlRequest(
            messageType: Int,
            payload: ByteArray,
        ): Long? {
            sendCalls.incrementAndGet()
            lastMessageType = messageType
            lastPayload = payload.clone()
            return correlationId
        }

        override fun sendPingResponse(
            correlationId: Long,
            token: ByteArray,
        ): Boolean = false

        override fun finishControlStream(): Boolean = false

        override fun close() {
            closeCalls.incrementAndGet()
        }
    }

    private companion object {
        val HOST_ID = ByteArray(16) { (it + 1).toByte() }
        const val HOST_ID_TEXT = "01020304-0506-0708-090a-0b0c0d0e0f10"
    }
}
