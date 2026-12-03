package com.limelight

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.ViewModelStore
import com.limelight.nvstream.quic.PairedHostEndpoint
import com.limelight.nvstream.quic.SessionReadyRequest
import com.limelight.nvstream.quic.StartSessionRequest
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
import org.junit.Assert.assertEquals
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger

/**
 * Exercises configuration retention and exact Picker Connection ownership in the Screen Picker
 * ViewModel.
 */
class PairedQuicHostsViewModelTest {
    /** Verifies repeated starts in one visible lifecycle perform exactly one directory refresh. */
    @Test
    fun firstForegroundEntryRefreshesDirectoryExactlyOnce() {
        val fixture = Fixture()
        try {
            fixture.viewModel.enterForeground()
            fixture.viewModel.enterForeground()

            assertEquals(1, fixture.gateway.listCalls.get())
            assertEquals(
                HOST_ID_TEXT,
                fixture.viewModel.models.value.hosts
                    .single()
                    .hostId,
            )
        } finally {
            fixture.store.clear()
        }
    }

    /** Verifies an explicit user refresh always performs a new durable directory read. */
    @Test
    fun explicitRefreshReloadsDirectory() {
        val fixture = Fixture()
        try {
            fixture.viewModel.enterForeground()

            fixture.viewModel.refresh()

            assertEquals(2, fixture.gateway.listCalls.get())
        } finally {
            fixture.store.clear()
        }
    }

    /** Verifies a stale or malformed Display selection cannot produce a stream launch target. */
    @Test
    fun invalidDisplaySelectionDoesNotProduceLaunchTarget() {
        val fixture = Fixture()
        try {
            fixture.viewModel.enterForeground()

            assertNull(
                fixture.viewModel.prepareStreamLaunch(
                    HOST_ID_TEXT,
                    ByteArray(0),
                ),
            )
        } finally {
            fixture.store.clear()
        }
    }

    /** Verifies the narrow factory refuses to construct an unrelated ViewModel type. */
    @Test
    fun factoryRejectsUnrelatedViewModelType() {
        val fixture = Fixture()
        try {
            assertThrows(IllegalArgumentException::class.java) {
                PairedQuicHostsViewModelFactory(fixture.gateway)
                    .create(UnrelatedViewModel::class.java)
            }
        } finally {
            fixture.store.clear()
        }
    }

    /**
     * Verifies a configuration handoff retains the exact READY model and handle without another
     * directory read or Streaming admission.
     */
    @Test
    fun configurationHandoffRetainsReadyConnectionAndModel() {
        val fixture = Fixture()
        try {
            fixture.viewModel.enterForeground()
            assertTrue(fixture.viewModel.selectHost(HOST_ID_TEXT))
            fixture.gateway.emitReady()
            val retained = fixture.viewModel.models.value

            fixture.viewModel.leaveForeground(retainForConfigurationChange = true)
            fixture.viewModel.enterForeground()

            assertSame(retained, fixture.viewModel.models.value)
            assertEquals(
                PairedQuicHostConnectionState.READY,
                retained.hosts.single().connectionState,
            )
            assertEquals(1, fixture.gateway.listCalls.get())
            assertEquals(1, fixture.gateway.startCalls.get())
            assertEquals(0, fixture.handle.closeCalls.get())
            assertEquals(HOST_ID_TEXT, fixture.viewModel.selectedHostId.value)
        } finally {
            fixture.store.clear()
        }
    }

    /** Verifies dismissing the retained picker clears selection and releases its exact handle. */
    @Test
    fun clearingHostSelectionReleasesPickerConnection() {
        val fixture = Fixture()
        try {
            fixture.viewModel.enterForeground()
            assertTrue(fixture.viewModel.selectHost(HOST_ID_TEXT))
            fixture.gateway.emitReady()

            fixture.viewModel.clearHostSelection()

            assertNull(fixture.viewModel.selectedHostId.value)
            assertEquals(1, fixture.handle.closeCalls.get())
            assertEquals(
                PairedQuicHostConnectionState.IDLE,
                fixture.viewModel.models.value.hosts
                    .single()
                    .connectionState,
            )
            fixture.gateway.emitReady()
            assertEquals(
                PairedQuicHostConnectionState.IDLE,
                fixture.viewModel.models.value.hosts
                    .single()
                    .connectionState,
            )
        } finally {
            fixture.store.clear()
        }
    }

    @Test
    fun hostTapOffersTheSavedDisplayOnceAndExplicitPickerClearsIt() {
        val fixture = Fixture()
        val id = ByteArray(16) { 2 }
        try {
            fixture.viewModel.enterForeground()
            assertTrue(fixture.viewModel.selectHost(HOST_ID_TEXT, id))
            assertArrayEquals(id, fixture.viewModel.takeResumeDisplayId(HOST_ID_TEXT))
            assertNull(fixture.viewModel.takeResumeDisplayId(HOST_ID_TEXT))
            fixture.viewModel.selectHost(HOST_ID_TEXT, id)
            fixture.viewModel.selectHost(HOST_ID_TEXT)
            assertNull(fixture.viewModel.takeResumeDisplayId(HOST_ID_TEXT))
        } finally {
            fixture.store.clear()
        }
    }

    /**
     * Verifies a real visibility loss closes the handle once, resets presentation, and requires a
     * fresh directory read on the next foreground entry.
     */
    @Test
    fun realStopClosesConnectionAndNextForegroundRefreshes() {
        val fixture = Fixture()
        try {
            fixture.viewModel.enterForeground()
            assertTrue(fixture.viewModel.loadScreensForHost(HOST_ID_TEXT))
            fixture.gateway.emitReady()

            fixture.viewModel.leaveForeground(retainForConfigurationChange = false)
            fixture.viewModel.leaveForeground(retainForConfigurationChange = false)

            assertEquals(1, fixture.handle.closeCalls.get())
            assertEquals(
                PairedQuicHostConnectionState.IDLE,
                fixture.viewModel.models.value.hosts
                    .single()
                    .connectionState,
            )
            assertEquals(1, fixture.gateway.listCalls.get())

            fixture.viewModel.enterForeground()

            assertEquals(2, fixture.gateway.listCalls.get())
            assertEquals(1, fixture.gateway.startCalls.get())
        } finally {
            fixture.store.clear()
        }
    }

    /**
     * Verifies clearing the retained screen scope closes its handle and invalidates every late
     * transport callback.
     */
    @Test
    fun clearingViewModelStoreClosesConnectionAndRejectsLateCallbacks() {
        val fixture = Fixture()
        fixture.viewModel.enterForeground()
        assertTrue(fixture.viewModel.loadScreensForHost(HOST_ID_TEXT))
        fixture.gateway.emitReady()
        val retained = fixture.viewModel.models.value
        val sendsBeforeClear = fixture.handle.hostInfoRequestCalls.get()

        fixture.store.clear()
        fixture.gateway.emitReady()

        assertEquals(1, fixture.handle.closeCalls.get())
        assertEquals(sendsBeforeClear, fixture.handle.hostInfoRequestCalls.get())
        assertSame(retained, fixture.viewModel.models.value)
    }

    /**
     * Retained ViewModel test fixture with one deterministic paired Host and caller-owned handle.
     */
    private class Fixture {
        val handle = RecordingHandle()
        val gateway = RecordingGateway(handle)
        val store = ViewModelStore()
        val viewModel =
            ViewModelProvider(
                store,
                PairedQuicHostsViewModelFactory(gateway),
            )[PairedQuicHostsViewModel::class.java]
    }

    /**
     * Deterministic runtime boundary that records directory and admission work.
     *
     * @param handle Exact handle returned by the single supported Streaming admission.
     */
    private class RecordingGateway(
        private val handle: StreamingSessionHandle,
    ) : PairedQuicHostsGateway {
        val listCalls = AtomicInteger()
        val startCalls = AtomicInteger()
        private var listener: StreamingSessionListener? = null

        override fun listPairedHostEndpoints(): List<PairedHostEndpoint> {
            listCalls.incrementAndGet()
            return listOf(PairedHostEndpoint(HOST_ID, "host.example", 47989))
        }

        override fun startStreamingSessionForPairedHost(
            hostId: ByteArray,
            listener: StreamingSessionListener,
        ): StreamingSessionStartResult {
            require(hostId.contentEquals(HOST_ID))
            startCalls.incrementAndGet()
            this.listener = listener
            return StreamingSessionStartResult.Started(handle)
        }

        /** Publish one READY transition on the current admission listener. */
        fun emitReady() {
            listener?.onEvent(
                StreamingSessionEvent.StateChanged(
                    StreamingSessionSnapshot(
                        HOST_ID_TEXT,
                        StreamingSessionState.READY,
                        READY_GENERATION,
                        null,
                        null,
                        StreamingRouteCoordinates("winner.example", 48000),
                    ),
                ),
            )
        }
    }

    /** Caller handle that records control-probe and close ownership. */
    private class RecordingHandle : StreamingSessionHandle {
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
        val closeCalls = AtomicInteger()

        override fun sendGetHostInfoRequest(): Long {
            hostInfoRequestCalls.incrementAndGet()
            return HOST_INFO_CORRELATION_ID
        }

        override fun sendGetDisplayListRequest(): Long? = null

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
        ): Boolean = false

        override fun finishControlStream(): Boolean = false

        override fun close() {
            closeCalls.incrementAndGet()
        }
    }

    /** Unrelated type used to exercise the factory's defensive type boundary. */
    private class UnrelatedViewModel : ViewModel()

    private companion object {
        val HOST_ID = ByteArray(16) { (it + 1).toByte() }
        const val HOST_ID_TEXT = "01020304-0506-0708-090a-0b0c0d0e0f10"
        const val READY_GENERATION = 41L
        const val HOST_INFO_CORRELATION_ID = 73L
    }
}
