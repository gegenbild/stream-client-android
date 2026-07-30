package com.limelight

import com.limelight.nvstream.quic.AcceptedVideoConfiguration
import com.limelight.nvstream.quic.DisplayCatalogSnapshot
import com.limelight.nvstream.quic.PairedHostEndpoint
import com.limelight.nvstream.quic.ProtocolV1FailureStatus
import com.limelight.nvstream.quic.QuicDisplayTarget
import com.limelight.nvstream.quic.QuicVideoChroma
import com.limelight.nvstream.quic.QuicVideoCodec
import com.limelight.nvstream.quic.QuicVideoDynamicRange
import com.limelight.nvstream.quic.SessionReadyRequest
import com.limelight.nvstream.quic.StartSessionRequest
import com.limelight.nvstream.quic.StartSessionResponse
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
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger

/**
 * Exercises exact-screen revalidation and typed direct-session transaction ownership.
 */
class DirectDisplayStreamControllerTest {
    /**
     * Verifies a fresh exact catalog match is the sole path through START_SESSION and READY.
     */
    @Test
    fun exactFreshScreenCompletesTypedSessionNegotiation() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val models = ArrayList<DirectDisplayStreamModel>()
        val controller = controller(gateway, models)
        try {
            assertTrue(controller.start())
            assertEquals(DirectDisplayStreamState.CONNECTING, models.last().state)
            assertArrayEquals(HOST_ID, gateway.capturedHostId)
            assertTrue(gateway.retainedHostId.all { it == 0.toByte() })

            gateway.emitState(StreamingSessionState.READY)
            assertEquals(1, handle.displayRequests.get())
            assertEquals(
                DirectDisplayStreamState.VERIFYING_SCREEN,
                models.last().state,
            )

            gateway.emitCatalog(
                DisplayCatalogSnapshot(
                    handle.displayCorrelation,
                    CATALOG_REVISION,
                    listOf(display(DISPLAY_ID, "Chosen screen", primary = false)),
                ),
            )
            val startRequest = requireNotNull(handle.startRequest)
            assertArrayEquals(DISPLAY_ID, startRequest.copyDisplayId())
            assertEquals(CATALOG_REVISION, startRequest.catalogRevision)
            assertEquals(1920, startRequest.width)
            assertEquals(1080, startRequest.height)
            assertEquals(listOf(QuicVideoCodec.H264), startRequest.codecPreferences)
            assertEquals(DirectDisplayStreamState.NEGOTIATING_SESSION, models.last().state)
            assertEquals("Chosen screen", models.last().screenLabel)

            gateway.emitStartSucceeded(startRequest, response(handle.startCorrelation))
            val readyRequest = requireNotNull(handle.readyRequest)
            assertTrue(readyRequest.matches(response(handle.startCorrelation)))
            assertEquals(
                DirectDisplayStreamState.CONFIRMING_SESSION,
                models.last().state,
            )

            gateway.emitReadySucceeded(handle.readyCorrelation)
            assertEquals(DirectDisplayStreamState.STREAMING, models.last().state)
            assertNotNull(models.last().acceptedVideo)
            assertTrue(models.last().sessionReady === readyRequest)
            assertEquals(0, handle.closeCalls.get())
            assertFalse(controller.start())
        } finally {
            controller.close()
        }
        assertEquals(1, handle.closeCalls.get())
    }

    /**
     * Verifies a changed revision fails even when an identically labelled primary record retains
     * the old opaque ID.
     */
    @Test
    fun changedCatalogRevisionNeverFallsBackToMatchingDisplay() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val controller = controller(gateway)
        try {
            controller.start()
            gateway.emitState(StreamingSessionState.READY)
            gateway.emitCatalog(
                DisplayCatalogSnapshot(
                    handle.displayCorrelation,
                    CATALOG_REVISION + 1,
                    listOf(display(DISPLAY_ID, "Desktop", primary = true)),
                ),
            )

            assertEquals(DirectDisplayStreamState.FAILED, controller.model.state)
            assertEquals(
                DirectDisplayStreamFailure.SCREEN_CATALOG_CHANGED,
                controller.model.failure,
            )
            assertNull(handle.startRequest)
            assertEquals(1, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies label, primary status, and list position cannot replace an absent opaque ID.
     */
    @Test
    fun absentOpaqueIdNeverFallsBackToLabelPrimaryOrOrdinal() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val controller = controller(gateway)
        try {
            controller.start()
            gateway.emitState(StreamingSessionState.READY)
            gateway.emitCatalog(
                DisplayCatalogSnapshot(
                    handle.displayCorrelation,
                    CATALOG_REVISION,
                    listOf(
                        display(displayId(2), "Desktop", primary = true),
                        display(displayId(3), "Desktop", primary = false),
                    ),
                ),
            )

            assertEquals(DirectDisplayStreamState.FAILED, controller.model.state)
            assertEquals(
                DirectDisplayStreamFailure.SCREEN_UNAVAILABLE,
                controller.model.failure,
            )
            assertNull(handle.startRequest)
            assertEquals(1, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies READY and every typed response may be coalesced before their send calls return.
     */
    @Test
    fun synchronousReadyAndResponsesPreserveAttemptOwnership() {
        val handle = FakeHandle()
        val gateway =
            FakeGateway(
                StreamingSessionStartResult.Started(handle),
                readyBeforeStartReturn = true,
            )
        handle.onDisplayRequest = {
            gateway.emitCatalog(
                DisplayCatalogSnapshot(
                    handle.displayCorrelation,
                    CATALOG_REVISION,
                    listOf(display(DISPLAY_ID, "Exact", primary = false)),
                ),
            )
        }
        handle.onStartRequest = { request ->
            gateway.emitStartSucceeded(request, response(handle.startCorrelation))
        }
        handle.onReadyRequest = {
            gateway.emitReadySucceeded(handle.readyCorrelation)
        }
        val controller = controller(gateway)
        try {
            assertTrue(controller.start())

            assertEquals(DirectDisplayStreamState.STREAMING, controller.model.state)
            assertEquals(1, handle.displayRequests.get())
            assertEquals(1, handle.startRequests.get())
            assertEquals(1, handle.readyRequests.get())
            assertEquals(0, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies the originating immutable START request is part of response ownership.
     */
    @Test
    fun differentOriginatingStartRequestFailsClosed() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val controller = controller(gateway)
        try {
            controller.start()
            gateway.emitState(StreamingSessionState.READY)
            gateway.emitCatalog(
                DisplayCatalogSnapshot(
                    handle.displayCorrelation,
                    CATALOG_REVISION,
                    listOf(display(DISPLAY_ID, "Exact", primary = false)),
                ),
            )
            val different =
                VIDEO_PREFERENCES.createStartRequest(
                    DirectDisplayLaunchTarget(
                        HOST_ID_TEXT,
                        DISPLAY_ID,
                        CATALOG_REVISION,
                    ),
                )
            gateway.emitStartSucceeded(
                different,
                response(handle.startCorrelation),
            )

            assertEquals(DirectDisplayStreamState.FAILED, controller.model.state)
            assertEquals(
                DirectDisplayStreamFailure.PROTOCOL_FAILED,
                controller.model.failure,
            )
            assertEquals(1, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies defined Host rejection status remains typed and the handle is closed.
     */
    @Test
    fun sessionReadyRejectionIsSurfacedAndClosed() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val controller = controller(gateway)
        try {
            negotiateThroughStartResponse(gateway, handle, controller)
            gateway.emitReadyFailed(
                handle.readyCorrelation,
                ProtocolV1FailureStatus.CONFLICT,
            )

            assertEquals(DirectDisplayStreamState.FAILED, controller.model.state)
            assertEquals(
                DirectDisplayStreamFailure.SESSION_READY_REJECTED,
                controller.model.failure,
            )
            assertEquals(
                ProtocolV1FailureStatus.CONFLICT,
                controller.model.protocolStatus,
            )
            assertEquals(1, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies stopping synchronously releases the reservation and ignores stale terminal events.
     */
    @Test
    fun stopClosesSynchronouslyAndInvalidatesListener() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val models = ArrayList<DirectDisplayStreamModel>()
        val controller = controller(gateway, models)
        try {
            controller.start()
            gateway.emitState(StreamingSessionState.READY)

            controller.stop()
            assertEquals(1, handle.closeCalls.get())
            assertEquals(DirectDisplayStreamState.STOPPED, controller.model.state)

            gateway.emitState(
                StreamingSessionState.FAILED,
                StreamingConnectionFailure.HANDSHAKE_FAILED,
            )
            assertEquals(DirectDisplayStreamState.STOPPED, controller.model.state)
            assertTrue(controller.start())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies every synchronous start disposition maps to a stable failure.
     */
    @Test
    fun startDispositionsMapWithoutFallback() {
        val cases =
            listOf(
                StreamingSessionStartResult.UnknownHost to
                    DirectDisplayStreamFailure.UNKNOWN_HOST,
                StreamingSessionStartResult.AlreadyActive to
                    DirectDisplayStreamFailure.ALREADY_ACTIVE,
                StreamingSessionStartResult.AtCapacity to
                    DirectDisplayStreamFailure.AT_CAPACITY,
                StreamingSessionStartResult.FailedToStart to
                    DirectDisplayStreamFailure.FAILED_TO_START,
            )
        for ((result, failure) in cases) {
            val controller = controller(FakeGateway(result))
            try {
                assertTrue(controller.start())
                assertEquals(DirectDisplayStreamState.FAILED, controller.model.state)
                assertEquals(failure, controller.model.failure)
            } finally {
                controller.close()
            }
        }
    }

    /**
     * Advance one controller through a successful START_SESSION response.
     *
     * @param gateway Fake event source.
     * @param handle Recording handle.
     * @param controller Controller under test.
     */
    private fun negotiateThroughStartResponse(
        gateway: FakeGateway,
        handle: FakeHandle,
        controller: DirectDisplayStreamController,
    ) {
        controller.start()
        gateway.emitState(StreamingSessionState.READY)
        gateway.emitCatalog(
            DisplayCatalogSnapshot(
                handle.displayCorrelation,
                CATALOG_REVISION,
                listOf(display(DISPLAY_ID, "Exact", primary = false)),
            ),
        )
        val request = requireNotNull(handle.startRequest)
        gateway.emitStartSucceeded(request, response(handle.startCorrelation))
    }

    /**
     * Construct the standard controller fixture.
     *
     * @param gateway Fake runtime boundary.
     * @param models Optional state collector.
     * @return Controller under test.
     */
    private fun controller(
        gateway: FakeGateway,
        models: MutableList<DirectDisplayStreamModel> = ArrayList(),
    ): DirectDisplayStreamController =
        DirectDisplayStreamController(
            gateway,
            DirectDisplayLaunchTarget(
                HOST_ID_TEXT,
                DISPLAY_ID,
                CATALOG_REVISION,
            ),
            VIDEO_PREFERENCES,
            models::add,
        )

    /**
     * Runtime boundary with direct control over ordered listener events.
     *
     * @param startResult Synchronous start disposition.
     * @param readyBeforeStartReturn Whether READY is emitted before returning [startResult].
     */
    private class FakeGateway(
        private val startResult: StreamingSessionStartResult,
        private val readyBeforeStartReturn: Boolean = false,
    ) : PairedQuicHostsGateway {
        var listener: StreamingSessionListener? = null
        var capturedHostId = ByteArray(0)
        var retainedHostId = ByteArray(0)

        override fun listPairedHostEndpoints(): List<PairedHostEndpoint> = emptyList()

        override fun startStreamingSessionForPairedHost(
            hostId: ByteArray,
            listener: StreamingSessionListener,
        ): StreamingSessionStartResult {
            capturedHostId = hostId.clone()
            retainedHostId = hostId
            this.listener = listener
            if (readyBeforeStartReturn) {
                emitState(StreamingSessionState.READY)
            }
            return startResult
        }

        /**
         * Emit one runtime state.
         *
         * @param state State value.
         * @param failure Optional sanitized failure.
         */
        fun emitState(
            state: StreamingSessionState,
            failure: StreamingConnectionFailure? = null,
        ) {
            listener?.onEvent(
                StreamingSessionEvent.StateChanged(
                    StreamingSessionSnapshot(
                        HOST_ID_TEXT,
                        state,
                        if (state == StreamingSessionState.READY) GENERATION else null,
                        null,
                        failure,
                    ),
                ),
            )
        }

        /**
         * Emit a fresh Display Catalog.
         *
         * @param snapshot Strict catalog.
         */
        fun emitCatalog(snapshot: DisplayCatalogSnapshot) {
            listener?.onEvent(
                StreamingSessionEvent.DisplayCatalogReceived(
                    HOST_ID_TEXT,
                    GENERATION,
                    snapshot,
                ),
            )
        }

        /**
         * Emit successful START_SESSION.
         *
         * @param request Exact originating request.
         * @param response Strict Host proposal.
         */
        fun emitStartSucceeded(
            request: StartSessionRequest,
            response: StartSessionResponse,
        ) {
            listener?.onEvent(
                StreamingSessionEvent.StartSessionSucceeded(
                    HOST_ID_TEXT,
                    GENERATION,
                    request,
                    response,
                ),
            )
        }

        /**
         * Emit successful SESSION_READY.
         *
         * @param correlationId Exact request correlation.
         */
        fun emitReadySucceeded(correlationId: Long) {
            val request =
                requireNotNull(
                    (startResult as StreamingSessionStartResult.Started)
                        .handle
                        .let { it as FakeHandle }
                        .readyRequest,
                )
            listener?.onEvent(
                StreamingSessionEvent.SessionReadySucceeded(
                    HOST_ID_TEXT,
                    GENERATION,
                    request,
                    correlationId,
                ),
            )
        }

        /**
         * Emit rejected SESSION_READY.
         *
         * @param correlationId Exact request correlation.
         * @param status Defined Host status.
         */
        fun emitReadyFailed(
            correlationId: Long,
            status: ProtocolV1FailureStatus,
        ) {
            val request =
                requireNotNull(
                    (startResult as StreamingSessionStartResult.Started)
                        .handle
                        .let { it as FakeHandle }
                        .readyRequest,
                )
            listener?.onEvent(
                StreamingSessionEvent.SessionReadyRequestFailed(
                    HOST_ID_TEXT,
                    GENERATION,
                    request,
                    correlationId,
                    status,
                ),
            )
        }
    }

    /**
     * Recording typed handle.
     */
    private class FakeHandle : StreamingSessionHandle {
        override val snapshot =
            StreamingSessionSnapshot(
                HOST_ID_TEXT,
                StreamingSessionState.STARTING,
                null,
                null,
                null,
            )
        val displayCorrelation = 41L
        val startCorrelation = 42L
        val readyCorrelation = 43L
        val displayRequests = AtomicInteger()
        val startRequests = AtomicInteger()
        val readyRequests = AtomicInteger()
        val closeCalls = AtomicInteger()
        var startRequest: StartSessionRequest? = null
        var readyRequest: SessionReadyRequest? = null
        var onDisplayRequest: (() -> Unit)? = null
        var onStartRequest: ((StartSessionRequest) -> Unit)? = null
        var onReadyRequest: (() -> Unit)? = null

        override fun sendControlRequest(
            messageType: Int,
            payload: ByteArray,
        ): Long? = null

        override fun sendGetAppListRequest(
            cursor: ByteArray?,
            maximumEntries: Int,
        ): Long? = null

        override fun sendGetDisplayListRequest(): Long? {
            displayRequests.incrementAndGet()
            onDisplayRequest?.invoke()
            return displayCorrelation
        }

        override fun sendStartSessionRequest(request: StartSessionRequest): Long? {
            startRequests.incrementAndGet()
            startRequest = request
            onStartRequest?.invoke(request)
            return startCorrelation
        }

        override fun sendSessionReadyRequest(request: SessionReadyRequest): Long? {
            readyRequests.incrementAndGet()
            readyRequest = request
            onReadyRequest?.invoke()
            return readyCorrelation
        }

        override fun sendPingResponse(
            correlationId: Long,
            token: ByteArray,
        ): Boolean = true

        override fun finishControlStream(): Boolean = false

        override fun close() {
            closeCalls.incrementAndGet()
        }
    }

    private companion object {
        val HOST_ID = ByteArray(16) { (it + 1).toByte() }
        const val HOST_ID_TEXT = "01020304-0506-0708-090a-0b0c0d0e0f10"
        val DISPLAY_ID = displayId(1)
        const val CATALOG_REVISION = 9L
        const val GENERATION = 17L
        val VIDEO_PREFERENCES =
            DirectDisplayVideoPreferences(
                1920,
                1080,
                60,
                1,
                20_000,
            )

        /**
         * Build one nonzero opaque Display ID.
         *
         * @param value First byte.
         * @return Exact 16-byte ID.
         */
        fun displayId(value: Int): ByteArray =
            ByteArray(QuicDisplayTarget.DISPLAY_ID_BYTES).also {
                it[0] = value.toByte()
            }

        /**
         * Build one strict Display record.
         *
         * @param id Opaque Display ID.
         * @param label Presentation label.
         * @param primary Primary metadata flag.
         * @return Strict record.
         */
        fun display(
            id: ByteArray,
            label: String,
            primary: Boolean,
        ): QuicDisplayTarget =
            QuicDisplayTarget(
                id,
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

        /**
         * Build one strict H.264 Host proposal.
         *
         * @param correlationId Exact START_SESSION correlation.
         * @return Strict response.
         */
        fun response(correlationId: Long): StartSessionResponse =
            StartSessionResponse(
                correlationId,
                ByteArray(16).also { it[0] = 8 },
                3,
                1,
                1_200,
                1_024,
                AcceptedVideoConfiguration(
                    QuicVideoCodec.H264,
                    100,
                    8,
                    QuicVideoChroma.YUV420,
                    QuicVideoDynamicRange.SDR,
                    1920,
                    1080,
                    60,
                    1,
                    20_000,
                    0,
                    1,
                    0,
                    0,
                ),
            )
    }
}
