package com.limelight

import com.limelight.nvstream.quic.DisplayCatalogSnapshot
import com.limelight.nvstream.quic.HostInfoResponse
import com.limelight.nvstream.quic.HostSecurityBinding
import com.limelight.nvstream.quic.PairedHostEndpoint
import com.limelight.nvstream.quic.PairedHostSummary
import com.limelight.nvstream.quic.QuicDisplayTarget
import com.limelight.nvstream.quic.SessionReadyRequest
import com.limelight.nvstream.quic.StartSessionRequest
import com.limelight.nvstream.quic.StreamingConnectionFailure
import com.limelight.nvstream.quic.StreamingRouteCoordinates
import com.limelight.nvstream.quic.StreamingSessionEvent
import com.limelight.nvstream.quic.StreamingSessionHandle
import com.limelight.nvstream.quic.StreamingSessionListener
import com.limelight.nvstream.quic.StreamingSessionSnapshot
import com.limelight.nvstream.quic.StreamingSessionStartResult
import com.limelight.nvstream.quic.StreamingSessionState
import com.limelight.nvstream.quic.input.DirectDisplayInputSubmitResult
import com.limelight.nvstream.quic.input.DirectDisplayKeyUpdate
import com.limelight.nvstream.quic.input.DirectDisplayPointerUpdate
import com.limelight.nvstream.quic.input.DirectDisplayTouchUpdate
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
 * Exercises paired Host presentation, authenticated metadata races, failure mapping, and handle
 * ownership.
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
                PairedQuicHostConnectionState.IDLE,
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
     * Verifies a Paired Host with no enabled Route remains manageable but starts no transport.
     */
    @Test
    fun disabledOnlyHostRemainsVisibleWithoutConnectionAction() {
        val gateway = FakeGateway()
        gateway.hostSummaries =
            listOf(
                PairedHostSummary(
                    HOST_ID,
                    routeCount = 2,
                    enabledRouteCount = 0,
                    routeHost = null,
                    quicPort = null,
                ),
            )
        val models = ArrayList<PairedQuicHostsModel>()
        val controller = PairedQuicHostsController(gateway, models::add)
        try {
            controller.refresh()

            val host = models.last().hosts.single()
            assertNull(host.routeHost)
            assertNull(host.quicPort)
            assertEquals(2, host.routeCount)
            assertEquals(0, host.enabledRouteCount)
            assertFalse(controller.loadScreensForHost(HOST_ID_TEXT))
            assertEquals(0, gateway.startCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies READY queues one exact empty GET_HOST_INFO and reports only local acceptance.
     */
    @Test
    fun readyQueuesOneCanonicalEmptyHostInfo() {
        val handle = FakeHandle(correlationId = 41L)
        val gateway = FakeGateway(startResult = StreamingSessionStartResult.Started(handle))
        val models = ArrayList<PairedQuicHostsModel>()
        val controller = PairedQuicHostsController(gateway, models::add)
        try {
            controller.refresh()
            assertTrue(controller.loadScreensForHost(HOST_ID_TEXT))
            assertEquals(
                PairedQuicHostConnectionState.STARTING,
                models
                    .last()
                    .hosts
                    .single()
                    .connectionState,
            )
            assertArrayEquals(HOST_ID, gateway.capturedHostId)
            assertTrue(gateway.retainedHostIdArgument.all { it == 0.toByte() })

            gateway.emit(StreamingSessionState.READY)
            gateway.emit(StreamingSessionState.READY)

            assertEquals(1, handle.hostInfoRequestCalls.get())
            val ready = models.last().hosts.single()
            assertEquals(PairedQuicHostConnectionState.READY, ready.connectionState)
            assertEquals("winner.example", ready.routeHost)
            assertEquals(48000, ready.quicPort)
            assertEquals(PairedQuicHostInfoProbeState.ACCEPTED_LOCALLY, ready.hostInfoProbeState)
            assertEquals(41L, ready.hostInfoCorrelationId)
            assertNull(ready.hostInfo)
            assertNull(ready.failure)

            val response = hostInfoResponse(41)
            gateway.emitHostInfo(response)
            val authenticated = models.last().hosts.single()
            assertEquals(PairedQuicHostInfoProbeState.AUTHENTICATED, authenticated.hostInfoProbeState)
            assertEquals(41L, authenticated.hostInfoCorrelationId)
            assertEquals("Sunshine test", requireNotNull(authenticated.hostInfo).displayName)
            assertEquals(0, handle.closeCalls.get())
        } finally {
            controller.close()
        }
        assertEquals(1, handle.closeCalls.get())
    }

    /**
     * Verifies synchronous READY publication before Started returns still fails closed when the
     * required Host-information request cannot enter the local send queue.
     */
    @Test
    fun synchronousReadyBeforeHandleReturnRejectsFailedProbe() {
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
            controller.loadScreensForHost(HOST_ID_TEXT)

            assertEquals(1, handle.hostInfoRequestCalls.get())
            val ready = models.last().hosts.single()
            assertEquals(PairedQuicHostConnectionState.FAILED, ready.connectionState)
            assertEquals(PairedQuicHostInfoProbeState.REJECTED_LOCALLY, ready.hostInfoProbeState)
            assertNull(ready.hostInfoCorrelationId)
            assertEquals(PairedQuicHostFailure.HOST_INFO_FAILED, ready.failure)
            assertEquals(1, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies a current Host PING is echoed through the exact READY handle and local rejection
     * fails the attempt closed.
     */
    @Test
    fun hostPingEchoUsesCurrentHandleAndRejectsFailClosed() {
        val acceptedHandle = FakeHandle(correlationId = 41L, pingAccepted = true)
        val acceptedGateway =
            FakeGateway(startResult = StreamingSessionStartResult.Started(acceptedHandle))
        val acceptedController = PairedQuicHostsController(acceptedGateway) { }
        try {
            acceptedController.refresh()
            acceptedController.loadScreensForHost(HOST_ID_TEXT)
            acceptedGateway.emit(StreamingSessionState.READY)
            acceptedGateway.emitHostPing(7, byteArrayOf(9, 8, 7))

            assertEquals(1, acceptedHandle.pingCalls.get())
            assertEquals(7L, acceptedHandle.lastPingCorrelation)
            assertArrayEquals(byteArrayOf(9, 8, 7), acceptedHandle.lastPingToken)
            assertEquals(
                PairedQuicHostConnectionState.READY,
                acceptedController.model.hosts
                    .single()
                    .connectionState,
            )
        } finally {
            acceptedController.close()
        }

        val rejectedHandle = FakeHandle(correlationId = 41L, pingAccepted = false)
        val rejectedGateway =
            FakeGateway(startResult = StreamingSessionStartResult.Started(rejectedHandle))
        val rejectedController = PairedQuicHostsController(rejectedGateway) { }
        try {
            rejectedController.refresh()
            rejectedController.loadScreensForHost(HOST_ID_TEXT)
            rejectedGateway.emit(StreamingSessionState.READY)
            rejectedGateway.emitHostPing(8, ByteArray(0))

            val failed = rejectedController.model.hosts.single()
            assertEquals(PairedQuicHostConnectionState.FAILED, failed.connectionState)
            assertEquals(PairedQuicHostFailure.CONTROL_PROBE_FAILED, failed.failure)
            assertEquals(1, rejectedHandle.closeCalls.get())
        } finally {
            rejectedController.close()
        }
    }

    /**
     * Verifies a typed persisted response racing inside the local send call is deferred until the
     * returned correlation is installed, then becomes the authenticated acknowledgement.
     */
    @Test
    fun hostInfoResponseBeforeSendReturnsStillCorrelates() {
        val handle = FakeHandle(correlationId = 41L)
        val gateway =
            FakeGateway(
                startResult = StreamingSessionStartResult.Started(handle),
                stateBeforeStartReturn = StreamingSessionState.READY,
            )
        handle.sendAction = {
            gateway.emitHostInfo(hostInfoResponse(41))
        }
        val controller = PairedQuicHostsController(gateway) { }
        try {
            controller.refresh()
            controller.loadScreensForHost(HOST_ID_TEXT)

            val authenticated = controller.model.hosts.single()
            assertEquals(
                PairedQuicHostInfoProbeState.AUTHENTICATED,
                authenticated.hostInfoProbeState,
            )
            assertEquals(41L, authenticated.hostInfoCorrelationId)
            assertEquals("Sunshine test", requireNotNull(authenticated.hostInfo).displayName)
            assertEquals(0, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies authentication requests the Display Catalog, never defaults to a Desktop label,
     * and hands off only the exact opaque Display ID chosen by the user.
     */
    @Test
    fun authenticatedHostRequiresOpaqueDisplaySelection() {
        val handle = FakeHandle(correlationId = 41L)
        val gateway = FakeGateway(startResult = StreamingSessionStartResult.Started(handle))
        val models = ArrayList<PairedQuicHostsModel>()
        val controller = PairedQuicHostsController(gateway, models::add)
        try {
            controller.refresh()
            controller.loadScreensForHost(HOST_ID_TEXT)
            gateway.emit(StreamingSessionState.READY)
            gateway.emitHostInfo(hostInfoResponse(41))

            var host = controller.model.hosts.single()
            assertEquals(PairedQuicHostInfoProbeState.AUTHENTICATED, host.hostInfoProbeState)
            assertEquals(PairedQuicDisplayCatalogState.LOADING, host.displayCatalogState)
            assertEquals(1, handle.displayCatalogSendCalls.get())
            assertEquals(42L, host.displayCatalogCorrelationId)
            assertTrue(host.displays.isEmpty())

            val first = display(1, "Desktop", primary = true)
            val second = display(2, "Desktop", primary = false)
            gateway.emitDisplayCatalog(
                DisplayCatalogSnapshot(
                    42,
                    9,
                    listOf(first, second),
                ),
            )

            host = controller.model.hosts.single()
            assertEquals(PairedQuicDisplayCatalogState.COMPLETE, host.displayCatalogState)
            assertEquals(9L, host.displayCatalogRevision)
            assertEquals(2, host.displays.size)
            assertNull(
                controller.prepareStreamLaunch(
                    HOST_ID_TEXT,
                    "Desktop".toByteArray(),
                ),
            )
            assertEquals(0, handle.closeCalls.get())
            assertNull(
                controller.prepareStreamLaunch(
                    HOST_ID_TEXT,
                    ByteArray(QuicDisplayTarget.DISPLAY_ID_BYTES) { 0x7f },
                ),
            )
            assertEquals(0, handle.closeCalls.get())

            val chosenId = second.copyDisplayId()
            val target =
                requireNotNull(
                    controller.prepareStreamLaunch(
                        HOST_ID_TEXT,
                        chosenId,
                    ),
                )
            chosenId.fill(0)

            assertEquals(HOST_ID_TEXT, target.hostId)
            assertEquals(9L, target.catalogRevision)
            assertArrayEquals(second.copyDisplayId(), target.copyDisplayId())
            assertArrayEquals(HOST_ID, target.copyHostId())
            assertFalse(target.toString().contains(second.copyDisplayId().contentToString()))
            assertArrayEquals(first.copyDisplayId(), host.displays.first().copyDisplayId())
            assertEquals(1, handle.closeCalls.get())
            assertNull(
                controller.prepareStreamLaunch(
                    HOST_ID_TEXT,
                    second.copyDisplayId(),
                ),
            )
            gateway.emit(
                StreamingSessionState.FAILED,
                StreamingConnectionFailure.HANDSHAKE_FAILED,
            )
            assertEquals(
                PairedQuicHostConnectionState.READY,
                controller.model.hosts
                    .single()
                    .connectionState,
            )
        } finally {
            controller.close()
        }
    }

    /** Verifies authenticated Hosts without VIEW_DISPLAYS never receive a catalog request. */
    @Test
    fun displayCatalogRequiresViewDisplaysPermission() {
        val handle = FakeHandle(correlationId = 41L)
        val gateway = FakeGateway(startResult = StreamingSessionStartResult.Started(handle))
        val controller = PairedQuicHostsController(gateway) { }
        try {
            controller.refresh()
            controller.loadScreensForHost(HOST_ID_TEXT)
            gateway.emit(StreamingSessionState.READY)
            gateway.emitHostInfo(
                hostInfoResponse(
                    41,
                    aclPermissionBits =
                        HostSecurityBinding.ACL_PERMISSION_MASK and
                            HostSecurityBinding.ACL_PERMISSION_VIEW_DISPLAYS.inv(),
                ),
            )

            val host = controller.model.hosts.single()
            assertEquals(PairedQuicHostInfoProbeState.AUTHENTICATED, host.hostInfoProbeState)
            assertEquals(
                PairedQuicDisplayCatalogState.NOT_AUTHORIZED,
                host.displayCatalogState,
            )
            assertEquals(0, handle.displayCatalogSendCalls.get())
            assertTrue(host.displays.isEmpty())
            assertNull(controller.prepareStreamLaunch(HOST_ID_TEXT, displayId(1)))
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
                controller.loadScreensForHost(HOST_ID_TEXT)

                val failed = models.last().hosts.single()
                assertEquals(PairedQuicHostConnectionState.FAILED, failed.connectionState)
                assertEquals(expectedFailure, failed.failure)
                assertEquals(PairedQuicHostInfoProbeState.NOT_SENT, failed.hostInfoProbeState)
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
            controller.loadScreensForHost(HOST_ID_TEXT)
            gateway.emit(StreamingSessionState.READY)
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
            assertEquals("winner.example", failed.routeHost)
            assertEquals(48000, failed.quicPort)

            controller.loadScreensForHost(HOST_ID_TEXT)
            gateway.emit(StreamingSessionState.READY)
            gateway.emit(StreamingSessionState.CLOSED)
            failed = models.last().hosts.single()
            assertEquals(PairedQuicHostConnectionState.FAILED, failed.connectionState)
            assertEquals(PairedQuicHostFailure.SESSION_CLOSED, failed.failure)
            assertEquals("winner.example", failed.routeHost)
            assertEquals(48000, failed.quicPort)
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
            controller.loadScreensForHost(HOST_ID_TEXT)
            controller.stop()

            assertEquals(1, handle.closeCalls.get())
            assertEquals(
                PairedQuicHostConnectionState.IDLE,
                models
                    .last()
                    .hosts
                    .single()
                    .connectionState,
            )
            gateway.emit(StreamingSessionState.READY)
            assertEquals(0, handle.hostInfoRequestCalls.get())
            assertEquals(
                PairedQuicHostConnectionState.IDLE,
                models
                    .last()
                    .hosts
                    .single()
                    .connectionState,
            )
        } finally {
            controller.close()
        }
    }

    /** Verifies dismissing one picker closes its handle and invalidates every late callback. */
    @Test
    fun releaseScreensForHostReturnsOnlyThatPickerToIdle() {
        val handle = FakeHandle(correlationId = 5L)
        val gateway = FakeGateway(startResult = StreamingSessionStartResult.Started(handle))
        val models = ArrayList<PairedQuicHostsModel>()
        val controller = PairedQuicHostsController(gateway, models::add)
        try {
            controller.refresh()
            assertTrue(controller.loadScreensForHost(HOST_ID_TEXT))
            gateway.emit(StreamingSessionState.READY)
            gateway.emitHostInfo(hostInfoResponse(5))

            assertTrue(controller.releaseScreensForHost(HOST_ID_TEXT))

            assertEquals(1, handle.closeCalls.get())
            val released = models.last().hosts.single()
            assertEquals(PairedQuicHostConnectionState.IDLE, released.connectionState)
            assertEquals(PairedQuicHostInfoProbeState.NOT_SENT, released.hostInfoProbeState)
            assertTrue(released.displays.isEmpty())
            assertEquals("Sunshine test", released.lastAuthenticatedDisplayName)
            assertEquals("winner.example", released.routeHost)
            assertEquals(48000, released.quicPort)
            gateway.emit(StreamingSessionState.FAILED, StreamingConnectionFailure.TRANSPORT_CLOSED)
            assertEquals(
                PairedQuicHostConnectionState.IDLE,
                controller.model.hosts
                    .single()
                    .connectionState,
            )
            controller.refresh()
            assertEquals(
                "Sunshine test",
                controller.model.hosts
                    .single()
                    .lastAuthenticatedDisplayName,
            )
            assertFalse(
                controller.releaseScreensForHost(
                    "11111111-1111-1111-1111-111111111111",
                ),
            )
        } finally {
            controller.close()
        }
        assertEquals(1, handle.closeCalls.get())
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
                1 -> {
                    listOf(PairedHostEndpoint(HOST_ID, "initial.example", 47989))
                }

                2 -> {
                    directoryReadStarted.countDown()
                    check(releaseDirectoryRead.await(5, TimeUnit.SECONDS)) {
                        "Timed out releasing the blocked directory read"
                    }
                    listOf(PairedHostEndpoint(HOST_ID, "refreshed.example", 47989))
                }

                else -> {
                    error("Unexpected directory read $call")
                }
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
                assertTrue(controller.loadScreensForHost(HOST_ID_TEXT))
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
                PairedQuicHostConnectionState.IDLE,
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
                1 -> {
                    listOf(PairedHostEndpoint(HOST_ID, "initial.example", 47989))
                }

                2 -> {
                    staleReadStarted.countDown()
                    check(releaseStaleRead.await(5, TimeUnit.SECONDS)) {
                        "Timed out releasing the stale directory read"
                    }
                    listOf(PairedHostEndpoint(HOST_ID, "stale.example", 47989))
                }

                3 -> {
                    listOf(PairedHostEndpoint(HOST_ID, "fresh.example", 47989))
                }

                else -> {
                    error("Unexpected directory read $call")
                }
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
                assertEquals(
                    "fresh.example",
                    controller.model.hosts
                        .single()
                        .routeHost,
                )
            } finally {
                releaseStaleRead.countDown()
                staleThread.join(5_000)
            }

            assertFalse("Older refresh thread did not finish", staleThread.isAlive)
            staleFailure.get()?.let {
                throw AssertionError("Older concurrent refresh failed", it)
            }
            assertEquals(3, gateway.listCalls.get())
            assertEquals(
                "fresh.example",
                controller.model.hosts
                    .single()
                    .routeHost,
            )
            assertEquals(
                "fresh.example",
                models
                    .last()
                    .hosts
                    .single()
                    .routeHost,
            )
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
            assertFalse(controller.loadScreensForHost(HOST_ID_TEXT))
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
        var hostSummaries: List<PairedHostSummary>? = null
        val listCalls = AtomicInteger()
        val startCalls = AtomicInteger()

        override fun listPairedHostEndpoints(): List<PairedHostEndpoint> {
            val call = listCalls.incrementAndGet()
            if (failListing) {
                throw IllegalStateException("directory unavailable")
            }
            return listResult?.invoke(call) ?: endpoints
        }

        override fun listPairedHosts(): List<PairedHostSummary> {
            val summaries = hostSummaries
            if (summaries == null) {
                return super.listPairedHosts()
            }
            listCalls.incrementAndGet()
            if (failListing) {
                throw IllegalStateException("directory unavailable")
            }
            return summaries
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
                        if (state == StreamingSessionState.READY) 41L else null,
                        null,
                        failure,
                        if (state == StreamingSessionState.READY) {
                            StreamingRouteCoordinates("winner.example", 48000)
                        } else {
                            null
                        },
                    ),
                ),
            )
        }

        fun emitHostInfo(
            response: HostInfoResponse,
            generation: Long = 41,
        ) {
            listener?.onEvent(
                StreamingSessionEvent.HostInfoUpdated(
                    HOST_ID_TEXT,
                    generation,
                    response,
                ),
            )
        }

        fun emitHostPing(
            correlationId: Long,
            token: ByteArray,
            generation: Long = 41,
        ) {
            listener?.onEvent(
                StreamingSessionEvent.HostPingRequest(
                    HOST_ID_TEXT,
                    generation,
                    correlationId,
                    token,
                ),
            )
        }

        fun emitDisplayCatalog(
            snapshot: DisplayCatalogSnapshot,
            generation: Long = 41,
            hostId: String = HOST_ID_TEXT,
        ) {
            listener?.onEvent(
                StreamingSessionEvent.DisplayCatalogReceived(
                    hostId,
                    generation,
                    snapshot,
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
        private val pingAccepted: Boolean = false,
        private val displayCatalogCorrelationId: Long? = correlationId?.plus(1L),
    ) : StreamingSessionHandle {
        override val snapshot =
            StreamingSessionSnapshot(
                HOST_ID_TEXT,
                StreamingSessionState.STARTING,
                null,
                null,
                null,
                null,
            )
        val hostInfoRequestCalls = AtomicInteger()
        val pingCalls = AtomicInteger()
        val displayCatalogSendCalls = AtomicInteger()
        val closeCalls = AtomicInteger()
        var lastPingCorrelation = -1L
        var lastPingToken = ByteArray(0)
        var sendAction: (() -> Unit)? = null

        override fun sendGetHostInfoRequest(): Long? {
            hostInfoRequestCalls.incrementAndGet()
            sendAction?.invoke()
            return correlationId
        }

        override fun sendGetDisplayListRequest(): Long? {
            displayCatalogSendCalls.incrementAndGet()
            return displayCatalogCorrelationId
        }

        override fun sendStartSessionRequest(request: StartSessionRequest): Long? = null

        override fun sendSessionReadyRequest(request: SessionReadyRequest): Long? = null

        override fun prepareSessionReplacement(successor: StartSessionRequest): Long? = null

        override fun commitSessionReplacement(successor: SessionReadyRequest): Long? = null

        override fun cancelSessionReplacement(): Long? = null

        override fun requestIdr(): Long? = null

        override fun requestFreshIdr(): Long? = null

        override fun confirmVideoRecovery(frameId: Long): Boolean = false

        override fun sendDirectDisplayKey(update: DirectDisplayKeyUpdate): DirectDisplayInputSubmitResult =
            DirectDisplayInputSubmitResult.NOT_READY

        override fun sendDirectDisplayPointer(update: DirectDisplayPointerUpdate): DirectDisplayInputSubmitResult =
            DirectDisplayInputSubmitResult.NOT_READY

        override fun sendDirectDisplayTouch(update: DirectDisplayTouchUpdate): DirectDisplayInputSubmitResult =
            DirectDisplayInputSubmitResult.NOT_READY

        override fun sendPingResponse(
            correlationId: Long,
            token: ByteArray,
        ): Boolean {
            pingCalls.incrementAndGet()
            lastPingCorrelation = correlationId
            lastPingToken = token.clone()
            return pingAccepted
        }

        override fun finishControlStream(): Boolean = false

        override fun close() {
            closeCalls.incrementAndGet()
        }
    }

    private companion object {
        val HOST_ID = ByteArray(16) { (it + 1).toByte() }
        const val HOST_ID_TEXT = "01020304-0506-0708-090a-0b0c0d0e0f10"

        fun displayId(firstByte: Int): ByteArray =
            ByteArray(QuicDisplayTarget.DISPLAY_ID_BYTES).also {
                it[0] = firstByte.toByte()
            }

        fun display(
            idFirstByte: Int,
            label: String,
            primary: Boolean,
        ): QuicDisplayTarget =
            QuicDisplayTarget(
                displayId(idFirstByte),
                label.toByteArray(),
                1920,
                1080,
                60,
                1,
                0,
                0,
                QuicDisplayTarget.FLAG_METADATA_KNOWN or
                    if (primary) {
                        QuicDisplayTarget.FLAG_PRIMARY
                    } else {
                        0
                    },
            )

        fun hostInfoResponse(
            correlationId: Long,
            hostId: ByteArray = HOST_ID,
            aclPermissionBits: Long = 0x7f,
        ): HostInfoResponse =
            HostInfoResponse(
                correlationId,
                hostId,
                "Sunshine test".toByteArray(),
                "2026.7.30".toByteArray(),
                47989,
                0x3f,
                8,
                5,
                aclPermissionBits,
                2,
                HostSecurityBinding.VISIBILITY_SHARED,
            )
    }
}
