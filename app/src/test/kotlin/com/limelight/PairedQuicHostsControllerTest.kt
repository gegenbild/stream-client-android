package com.limelight

import com.limelight.nvstream.jni.ProtocolV1Bridge
import com.limelight.nvstream.quic.AppListPage
import com.limelight.nvstream.quic.HostInfoResponse
import com.limelight.nvstream.quic.HostSecurityBinding
import com.limelight.nvstream.quic.PairedHostEndpoint
import com.limelight.nvstream.quic.ProtocolV1FailureStatus
import com.limelight.nvstream.quic.QuicApplication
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
            assertEquals(ProtocolV1Bridge.MESSAGE_GET_HOST_INFO, handle.lastMessageType)
            assertArrayEquals(ByteArray(0), handle.lastPayload)
            val ready = models.last().hosts.single()
            assertEquals(PairedQuicHostConnectionState.READY, ready.connectionState)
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
            controller.testSecureConnection(HOST_ID_TEXT)

            assertEquals(1, handle.sendCalls.get())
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
            acceptedController.testSecureConnection(HOST_ID_TEXT)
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
            rejectedController.testSecureConnection(HOST_ID_TEXT)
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
            controller.testSecureConnection(HOST_ID_TEXT)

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
     * Verifies authenticated VIEW_CATALOG paging remains hidden until the final globally ordered
     * page and that retained opaque cursors are overwritten at completion.
     */
    @Test
    fun appListPublishesOnlyCompleteValidatedCatalogAndClearsCursors() {
        val handle = FakeHandle(correlationId = 41L)
        val gateway = FakeGateway(startResult = StreamingSessionStartResult.Started(handle))
        val controller = PairedQuicHostsController(gateway) { }
        try {
            controller.refresh()
            controller.testSecureConnection(HOST_ID_TEXT)
            gateway.emit(StreamingSessionState.READY)
            gateway.emitHostInfo(hostInfoResponse(41))

            var host = controller.model.hosts.single()
            assertEquals(PairedQuicAppListState.LOADING, host.appListState)
            assertTrue(host.applications.isEmpty())
            assertEquals(1, handle.appListSendCalls.get())
            assertNull(handle.lastAppListCursor)
            assertEquals(64, handle.lastAppListMaximumEntries)

            val cursor = ByteArray(16) { (it + 1).toByte() }
            gateway.emitAppListPage(
                appListPage(
                    42,
                    listOf(application("desktop", "Desktop")),
                    cursor,
                ),
            )

            host = controller.model.hosts.single()
            assertEquals(PairedQuicAppListState.LOADING, host.appListState)
            assertTrue(host.applications.isEmpty())
            assertEquals(2, handle.appListSendCalls.get())
            assertArrayEquals(cursor, handle.lastAppListCursor)
            val retainedCursor = retainedControllerCursors(controller).single()
            assertArrayEquals(cursor, retainedCursor)

            gateway.emitAppListPage(
                appListPage(
                    43,
                    listOf(application("steam", "Steam")),
                    null,
                ),
            )

            host = controller.model.hosts.single()
            assertEquals(PairedQuicAppListState.COMPLETE, host.appListState)
            assertEquals(listOf("desktop", "steam"), host.applications.map { it.applicationId })
            assertEquals(listOf("Desktop", "Steam"), host.applications.map { it.displayName })
            assertTrue(retainedCursor.all { it == 0.toByte() })
            assertTrue(retainedControllerCursors(controller).isEmpty())
            assertEquals(0, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies catalog retrieval never starts unless authenticated Host information contains
     * VIEW_CATALOG.
     */
    @Test
    fun appListIsNotRequestedWithoutViewCatalogPermission() {
        val handle = FakeHandle(correlationId = 41L)
        val gateway = FakeGateway(startResult = StreamingSessionStartResult.Started(handle))
        val controller = PairedQuicHostsController(gateway) { }
        try {
            controller.refresh()
            controller.testSecureConnection(HOST_ID_TEXT)
            gateway.emit(StreamingSessionState.READY)
            gateway.emitHostInfo(
                hostInfoResponse(
                    41,
                    aclPermissionBits =
                        HostSecurityBinding.ACL_PERMISSION_MASK and
                            HostSecurityBinding.ACL_PERMISSION_VIEW_CATALOG.inv(),
                ),
            )

            val host = controller.model.hosts.single()
            assertEquals(PairedQuicHostInfoProbeState.AUTHENTICATED, host.hostInfoProbeState)
            assertEquals(PairedQuicAppListState.NOT_AUTHORIZED, host.appListState)
            assertEquals(0, handle.appListSendCalls.get())
            assertTrue(host.applications.isEmpty())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies duplicate IDs, global out-of-order IDs, and cursor loops fail the exact connection
     * without ever exposing the first staged page.
     */
    @Test
    fun appListRejectsDuplicateOutOfOrderAndCursorLoop() {
        data class InvalidSecondPage(
            val applicationId: String,
            val reuseCursor: Boolean,
        )
        val cases =
            listOf(
                InvalidSecondPage("middle", reuseCursor = false),
                InvalidSecondPage("alpha", reuseCursor = false),
                InvalidSecondPage("zulu", reuseCursor = true),
            )
        for (invalid in cases) {
            val handle = FakeHandle(correlationId = 41L)
            val gateway = FakeGateway(startResult = StreamingSessionStartResult.Started(handle))
            val controller = PairedQuicHostsController(gateway) { }
            try {
                controller.refresh()
                controller.testSecureConnection(HOST_ID_TEXT)
                gateway.emit(StreamingSessionState.READY)
                gateway.emitHostInfo(hostInfoResponse(41))
                val firstCursor = ByteArray(16) { 1 }
                gateway.emitAppListPage(
                    appListPage(
                        42,
                        listOf(application("middle", "Middle")),
                        firstCursor,
                    ),
                )
                gateway.emitAppListPage(
                    appListPage(
                        43,
                        listOf(application(invalid.applicationId, "Invalid")),
                        if (invalid.reuseCursor) firstCursor else ByteArray(16) { 2 },
                    ),
                )

                val failed = controller.model.hosts.single()
                assertEquals(PairedQuicHostConnectionState.FAILED, failed.connectionState)
                assertEquals(PairedQuicHostFailure.APP_LIST_FAILED, failed.failure)
                assertEquals(PairedQuicAppListState.FAILED, failed.appListState)
                assertTrue(failed.applications.isEmpty())
                assertEquals(1, handle.closeCalls.get())
            } finally {
                controller.close()
            }
        }
    }

    /** Verifies controller page-count and complete-catalog count ceilings fail closed. */
    @Test
    fun appListEnforcesPageAndTotalApplicationLimits() {
        val mutations: List<(Any) -> Unit> =
            listOf(
                { entry ->
                    entry.javaClass.getDeclaredField("appListPageCount").apply {
                        isAccessible = true
                        setInt(entry, 64)
                    }
                },
                { entry ->
                    val stagedField =
                        entry.javaClass.getDeclaredField("stagedApplications").apply {
                            isAccessible = true
                        }
                    @Suppress("UNCHECKED_CAST")
                    val staged = stagedField.get(entry) as MutableList<QuicApplication>
                    val retained = application("retained", "Retained")
                    repeat(4_096) {
                        staged.add(retained)
                    }
                },
            )
        for (mutate in mutations) {
            val handle = FakeHandle(correlationId = 41L)
            val gateway = FakeGateway(startResult = StreamingSessionStartResult.Started(handle))
            val controller = PairedQuicHostsController(gateway) { }
            try {
                controller.refresh()
                controller.testSecureConnection(HOST_ID_TEXT)
                gateway.emit(StreamingSessionState.READY)
                gateway.emitHostInfo(hostInfoResponse(41))
                mutate(controllerEntry(controller))

                gateway.emitAppListPage(
                    appListPage(
                        42,
                        listOf(application("zulu", "Zulu")),
                        null,
                    ),
                )

                val failed = controller.model.hosts.single()
                assertEquals(PairedQuicHostConnectionState.FAILED, failed.connectionState)
                assertEquals(PairedQuicHostFailure.APP_LIST_FAILED, failed.failure)
                assertTrue(failed.applications.isEmpty())
                assertEquals(1, handle.closeCalls.get())
            } finally {
                controller.close()
            }
        }
    }

    /** Verifies a Host cannot exceed the exact maximum-entry count requested for each page. */
    @Test
    fun appListRejectsPageLargerThanRequestedMaximumEntries() {
        val handle = FakeHandle(correlationId = 41L)
        val gateway = FakeGateway(startResult = StreamingSessionStartResult.Started(handle))
        val controller = PairedQuicHostsController(gateway) { }
        try {
            controller.refresh()
            controller.testSecureConnection(HOST_ID_TEXT)
            gateway.emit(StreamingSessionState.READY)
            gateway.emitHostInfo(hostInfoResponse(41))
            assertEquals(64, handle.lastAppListMaximumEntries)

            val oversizedPage =
                (0..64).map {
                    val identifier = "application-${it.toString().padStart(2, '0')}"
                    application(identifier, "Application $it")
                }
            gateway.emitAppListPage(
                appListPage(
                    42,
                    oversizedPage,
                    null,
                ),
            )

            val failed = controller.model.hosts.single()
            assertEquals(PairedQuicHostConnectionState.FAILED, failed.connectionState)
            assertEquals(PairedQuicHostFailure.APP_LIST_FAILED, failed.failure)
            assertEquals(PairedQuicAppListState.FAILED, failed.appListState)
            assertTrue(failed.applications.isEmpty())
            assertEquals(1, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies cursor conflicts restart from the first page at most twice on the same READY
     * generation, then surface a stable status without closing the healthy control session.
     */
    @Test
    fun appListConflictRestartIsBoundedAndKeepsReadySession() {
        val handle = FakeHandle(correlationId = 41L)
        val gateway = FakeGateway(startResult = StreamingSessionStartResult.Started(handle))
        val controller = PairedQuicHostsController(gateway) { }
        try {
            controller.refresh()
            controller.testSecureConnection(HOST_ID_TEXT)
            gateway.emit(StreamingSessionState.READY)
            gateway.emitHostInfo(hostInfoResponse(41))

            gateway.emitAppListFailure(42, ProtocolV1FailureStatus.CONFLICT)
            assertEquals(2, handle.appListSendCalls.get())
            assertNull(handle.lastAppListCursor)
            gateway.emitAppListFailure(43, ProtocolV1FailureStatus.CONFLICT)
            assertEquals(3, handle.appListSendCalls.get())
            assertNull(handle.lastAppListCursor)
            gateway.emitAppListFailure(44, ProtocolV1FailureStatus.CONFLICT)

            val failed = controller.model.hosts.single()
            assertEquals(PairedQuicHostConnectionState.READY, failed.connectionState)
            assertEquals(PairedQuicAppListState.FAILED, failed.appListState)
            assertEquals(ProtocolV1FailureStatus.CONFLICT, failed.appListFailureStatus)
            assertNull(failed.failure)
            assertEquals(0, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies a later Host error discards new staging but retains the prior complete catalog
     * atomically, while a response delivered before send return still correlates.
     */
    @Test
    fun appListCoalescedResponseAndLaterFailureRetainPreviousCatalog() {
        val firstHandle = FakeHandle(correlationId = 41L)
        val gateway = FakeGateway(startResult = StreamingSessionStartResult.Started(firstHandle))
        val controller = PairedQuicHostsController(gateway) { }
        try {
            controller.refresh()
            controller.testSecureConnection(HOST_ID_TEXT)
            gateway.emit(StreamingSessionState.READY)
            gateway.emitHostInfo(hostInfoResponse(41))
            gateway.emitAppListPage(
                appListPage(
                    42,
                    listOf(application("desktop", "Desktop")),
                    null,
                ),
            )
            assertEquals(
                listOf("desktop"),
                controller.model.hosts.single().applications.map { it.applicationId },
            )

            val secondHandle = FakeHandle(correlationId = 51L)
            gateway.startResult = StreamingSessionStartResult.Started(secondHandle)
            secondHandle.appListSendAction = {
                gateway.emitAppListFailure(52, ProtocolV1FailureStatus.INTERNAL)
            }
            controller.testSecureConnection(HOST_ID_TEXT)
            gateway.emit(StreamingSessionState.READY)
            gateway.emitHostInfo(hostInfoResponse(51))

            val failed = controller.model.hosts.single()
            assertEquals(PairedQuicHostConnectionState.READY, failed.connectionState)
            assertEquals(PairedQuicAppListState.FAILED, failed.appListState)
            assertEquals(ProtocolV1FailureStatus.INTERNAL, failed.appListFailureStatus)
            assertEquals(listOf("desktop"), failed.applications.map { it.applicationId })
            assertEquals(0, secondHandle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies stop overwrites retained cursor capabilities and ignores a stale final page.
     */
    @Test
    fun appListLifecycleStopClearsCursorAndIgnoresStalePage() {
        val handle = FakeHandle(correlationId = 41L)
        val gateway = FakeGateway(startResult = StreamingSessionStartResult.Started(handle))
        val controller = PairedQuicHostsController(gateway) { }
        try {
            controller.refresh()
            controller.testSecureConnection(HOST_ID_TEXT)
            gateway.emit(StreamingSessionState.READY)
            gateway.emitHostInfo(hostInfoResponse(41))
            gateway.emitAppListPage(
                appListPage(
                    42,
                    listOf(application("desktop", "Desktop")),
                    ByteArray(16) { 9 },
                ),
            )
            val retainedCursor = retainedControllerCursors(controller).single()

            controller.stop()
            assertTrue(retainedCursor.all { it == 0.toByte() })
            assertTrue(retainedControllerCursors(controller).isEmpty())
            gateway.emitAppListPage(
                appListPage(
                    43,
                    listOf(application("steam", "Steam")),
                    null,
                ),
            )

            val stopped = controller.model.hosts.single()
            assertEquals(PairedQuicHostConnectionState.NOT_TESTED, stopped.connectionState)
            assertEquals(PairedQuicAppListState.NOT_REQUESTED, stopped.appListState)
            assertTrue(stopped.applications.isEmpty())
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
                        if (state == StreamingSessionState.READY) 41L else null,
                        null,
                        failure,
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

        fun emitAppListPage(
            page: AppListPage,
            generation: Long = 41,
            hostId: String = HOST_ID_TEXT,
        ) {
            listener?.onEvent(
                StreamingSessionEvent.AppListPageReceived(
                    hostId,
                    generation,
                    page,
                ),
            )
        }

        fun emitAppListFailure(
            correlationId: Long,
            status: ProtocolV1FailureStatus,
            generation: Long = 41,
            hostId: String = HOST_ID_TEXT,
        ) {
            listener?.onEvent(
                StreamingSessionEvent.AppListRequestFailed(
                    hostId,
                    generation,
                    correlationId,
                    status,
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
        appListCorrelationId: Long? = correlationId?.plus(1L),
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
        val pingCalls = AtomicInteger()
        val appListSendCalls = AtomicInteger()
        val closeCalls = AtomicInteger()
        var lastMessageType = -1
        var lastPayload = ByteArray(0)
        var lastPingCorrelation = -1L
        var lastPingToken = ByteArray(0)
        var sendAction: (() -> Unit)? = null
        var appListSendAction: (() -> Unit)? = null
        var lastAppListCursor: ByteArray? = null
        var lastAppListMaximumEntries = -1
        var nextAppListCorrelationId = appListCorrelationId

        override fun sendControlRequest(
            messageType: Int,
            payload: ByteArray,
        ): Long? {
            sendCalls.incrementAndGet()
            lastMessageType = messageType
            lastPayload = payload.clone()
            sendAction?.invoke()
            return correlationId
        }

        override fun sendGetAppListRequest(
            cursor: ByteArray?,
            maximumEntries: Int,
        ): Long? {
            appListSendCalls.incrementAndGet()
            lastAppListCursor = cursor?.clone()
            lastAppListMaximumEntries = maximumEntries
            appListSendAction?.invoke()
            val result = nextAppListCorrelationId
            if (result != null) {
                nextAppListCorrelationId = result + 1L
            }
            return result
        }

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

        fun application(
            applicationId: String,
            displayName: String,
        ): QuicApplication =
            QuicApplication(
                applicationId.toByteArray(),
                displayName.toByteArray(),
                null,
            )

        fun appListPage(
            correlationId: Long,
            applications: List<QuicApplication>,
            nextCursor: ByteArray?,
        ): AppListPage =
            AppListPage(
                correlationId,
                applications,
                nextCursor,
            )

        @Suppress("UNCHECKED_CAST")
        fun controllerEntry(
            controller: PairedQuicHostsController,
        ): Any {
            val entriesField =
                controller.javaClass.getDeclaredField("entries").apply {
                    isAccessible = true
                }
            val entries = entriesField.get(controller) as Map<String, Any>
            return entries.values.single()
        }

        @Suppress("UNCHECKED_CAST")
        fun retainedControllerCursors(
            controller: PairedQuicHostsController,
        ): MutableList<ByteArray> {
            val entry = controllerEntry(controller)
            val cursorsField =
                entry.javaClass.getDeclaredField("observedAppListCursors").apply {
                    isAccessible = true
                }
            return cursorsField.get(entry) as MutableList<ByteArray>
        }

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
