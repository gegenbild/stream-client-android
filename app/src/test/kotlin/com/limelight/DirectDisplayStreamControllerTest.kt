package com.limelight

import com.limelight.nvstream.quic.AcceptedVideoConfiguration
import com.limelight.nvstream.quic.DisplayCatalogSnapshot
import com.limelight.nvstream.quic.PairedHostEndpoint
import com.limelight.nvstream.quic.ProtocolV1FailureStatus
import com.limelight.nvstream.quic.QuicDisplayTarget
import com.limelight.nvstream.quic.QuicVideoChroma
import com.limelight.nvstream.quic.QuicVideoCodec
import com.limelight.nvstream.quic.QuicVideoDynamicRange
import com.limelight.nvstream.quic.QuicVideoRepair
import com.limelight.nvstream.quic.RequestIdrRequest
import com.limelight.nvstream.quic.RequestIdrResponse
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
import com.limelight.nvstream.quic.input.DirectDisplayInputSubmitResult
import com.limelight.nvstream.quic.input.DirectDisplayTouchContact
import com.limelight.nvstream.quic.input.DirectDisplayTouchPhase
import com.limelight.nvstream.quic.input.DirectDisplayTouchUpdate
import com.limelight.nvstream.quic.video.DirectDisplayVideoConfigureResult
import com.limelight.nvstream.quic.video.DirectDisplayVideoDecoderLimits
import com.limelight.nvstream.quic.video.DirectDisplayVideoSubmitResult
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.Closeable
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
        val operations = ArrayList<String>()
        val handle = FakeHandle(operations)
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val videoConsumer = FakeVideoConsumer(operations = operations)
        val models = ArrayList<DirectDisplayStreamModel>()
        val controller = controller(gateway, models, videoConsumer)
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

            val startResponse = response(handle.startCorrelation)
            gateway.emitStartSucceeded(startRequest, startResponse)
            assertTrue(videoConsumer.configuredVideo === startResponse.video)
            assertEquals(listOf("configure"), operations)
            assertEquals(
                DirectDisplayStreamState.INITIALIZING_DECODER,
                models.last().state,
            )
            assertEquals(0, handle.readyRequests.get())

            controller.onVideoConfigurationReady(startResponse.video)
            val readyRequest = requireNotNull(handle.readyRequest)
            assertTrue(readyRequest.matches(startResponse))
            assertEquals(listOf("configure", "session-ready"), operations)
            assertEquals(
                DirectDisplayStreamState.CONFIRMING_SESSION,
                models.last().state,
            )

            gateway.emitReadySucceeded(handle.readyCorrelation)
            assertEquals(DirectDisplayStreamState.WAITING_FOR_VIDEO, models.last().state)
            assertNotNull(models.last().acceptedVideo)
            assertTrue(models.last().sessionReady === readyRequest)
            assertEquals(0, handle.closeCalls.get())
            assertFalse(controller.start())

            controller.onFirstFrameRendered(FRAME_ID)
            assertEquals(DirectDisplayStreamState.STREAMING, models.last().state)
        } finally {
            controller.close()
        }
        assertEquals(1, handle.closeCalls.get())
    }

    /**
     * Verifies touch input can reach only the exact direct session activated by SESSION_READY.
     */
    @Test
    fun touchUpdatesRouteOnlyThroughActiveDirectSession() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val controller = controller(gateway)
        val down = touchUpdate(DirectDisplayTouchPhase.DOWN, contactId = 7L)
        val move = touchUpdate(DirectDisplayTouchPhase.MOVE, contactId = 7L)
        try {
            assertEquals(
                DirectDisplayInputSubmitResult.NOT_READY,
                controller.submitTouchUpdate(down),
            )
            negotiateThroughStartResponse(gateway, handle, controller)
            assertEquals(DirectDisplayStreamState.CONFIRMING_SESSION, controller.model.state)
            assertEquals(
                DirectDisplayInputSubmitResult.NOT_READY,
                controller.submitTouchUpdate(down),
            )

            gateway.emitReadySucceeded(handle.readyCorrelation)
            assertEquals(DirectDisplayStreamState.WAITING_FOR_VIDEO, controller.model.state)
            assertEquals(
                DirectDisplayInputSubmitResult.ACCEPTED,
                controller.submitTouchUpdate(down),
            )

            controller.onFirstFrameRendered(FRAME_ID)
            handle.touchSubmitResult = DirectDisplayInputSubmitResult.DROPPED
            assertEquals(
                DirectDisplayInputSubmitResult.DROPPED,
                controller.submitTouchUpdate(move),
            )
            assertEquals(listOf(down, move), handle.touchUpdates)

            controller.stop()
            assertEquals(
                DirectDisplayInputSubmitResult.NOT_READY,
                controller.submitTouchUpdate(
                    touchUpdate(DirectDisplayTouchPhase.CANCEL, contactId = 7L),
                ),
            )
            assertEquals(listOf(down, move), handle.touchUpdates)
        } finally {
            controller.close()
        }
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

            assertEquals(
                DirectDisplayStreamState.INITIALIZING_DECODER,
                controller.model.state,
            )
            assertEquals(0, handle.readyRequests.get())
            controller.onVideoConfigurationReady(
                requireNotNull(controller.model.acceptedVideo),
            )
            assertEquals(DirectDisplayStreamState.WAITING_FOR_VIDEO, controller.model.state)
            assertEquals(1, handle.displayRequests.get())
            assertEquals(1, handle.startRequests.get())
            assertEquals(1, handle.readyRequests.get())
            assertEquals(0, handle.closeCalls.get())

            controller.onFirstFrameRendered(FRAME_ID)
            assertEquals(DirectDisplayStreamState.STREAMING, controller.model.state)
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies one current-generation access unit reaches the consumer unchanged and successful
     * queueing alone cannot claim that a frame reached the Surface.
     */
    @Test
    fun videoAccessUnitPreservesGenerationAndWaitsForRenderedFrame() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val videoConsumer = FakeVideoConsumer()
        val controller = controller(gateway, videoConsumer = videoConsumer)
        try {
            val startResponse = negotiateThroughStartResponse(gateway, handle, controller)
            gateway.emitReadySucceeded(handle.readyCorrelation)
            assertEquals(DirectDisplayStreamState.WAITING_FOR_VIDEO, controller.model.state)

            val expectedAccessUnit = byteArrayOf(0, 0, 0, 1, 0x65, 0x11)
            val accessUnit = expectedAccessUnit.clone()
            gateway.emitVideoAccessUnit(
                accessUnit,
                frameId = FRAME_ID,
                keyFrame = true,
                codecConfigurationGeneration =
                    startResponse.video.codecConfigurationGeneration,
            )

            assertEquals(1, videoConsumer.submitCalls.get())
            assertArrayEquals(ByteArray(accessUnit.size), accessUnit)
            assertArrayEquals(expectedAccessUnit, videoConsumer.submittedAccessUnit)
            assertEquals(FRAME_ID, videoConsumer.submittedFrameId)
            assertTrue(videoConsumer.submittedKeyFrame)
            assertEquals(
                startResponse.video.codecConfigurationGeneration,
                videoConsumer.submittedCodecConfigurationGeneration,
            )
            assertEquals(DirectDisplayStreamState.WAITING_FOR_VIDEO, controller.model.state)

            controller.onFirstFrameRendered(FRAME_ID)
            assertEquals(DirectDisplayStreamState.STREAMING, controller.model.state)
            assertEquals(0, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies a missing first presentation requests one fresh IDR and then fails closed instead
     * of waiting forever.
     */
    @Test
    fun firstFrameWatchdogRecoversOnceThenFailsClosed() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val scheduler = FakeTimeoutScheduler()
        val controller = controller(gateway, timeoutScheduler = scheduler)
        try {
            negotiateThroughStartResponse(gateway, handle, controller)
            gateway.emitReadySucceeded(handle.readyCorrelation)

            assertEquals(1, scheduler.activeTaskCount)
            assertEquals(2_000L, scheduler.runNext())
            assertEquals(1, handle.requestFreshIdrCalls.get())
            assertEquals(DirectDisplayStreamState.WAITING_FOR_VIDEO, controller.model.state)
            assertEquals(1, scheduler.activeTaskCount)

            assertEquals(6_000L, scheduler.runNext())
            assertEquals(DirectDisplayStreamState.FAILED, controller.model.state)
            assertEquals(
                DirectDisplayStreamFailure.VIDEO_START_TIMEOUT,
                controller.model.failure,
            )
            assertEquals(1, handle.closeCalls.get())
            assertEquals(0, scheduler.activeTaskCount)
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies actual Surface presentation cancels both timeout stages and stale actions cannot
     * affect the streaming attempt.
     */
    @Test
    fun renderedFirstFrameCancelsWatchdog() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val scheduler = FakeTimeoutScheduler()
        val controller = controller(gateway, timeoutScheduler = scheduler)
        try {
            negotiateThroughStartResponse(gateway, handle, controller)
            gateway.emitReadySucceeded(handle.readyCorrelation)
            assertEquals(1, scheduler.activeTaskCount)

            controller.onFirstFrameRendered(FRAME_ID)

            assertEquals(DirectDisplayStreamState.STREAMING, controller.model.state)
            assertEquals(0, scheduler.activeTaskCount)
            assertNull(scheduler.runNextOrNull())
            assertEquals(0, handle.requestFreshIdrCalls.get())
            assertEquals(0, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies decoded output released to Surface is sufficient after recovery even when Android
     * omits the stronger actual-render callback.
     */
    @Test
    fun releasedSurfaceFrameCancelsTerminalWatchdogWithoutRenderCallback() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val scheduler = FakeTimeoutScheduler()
        val controller = controller(gateway, timeoutScheduler = scheduler)
        try {
            negotiateThroughStartResponse(gateway, handle, controller)
            gateway.emitReadySucceeded(handle.readyCorrelation)
            scheduler.runNext()
            assertEquals(1, handle.requestFreshIdrCalls.get())
            assertEquals(1, scheduler.activeTaskCount)

            controller.onFirstFrameReleasedToSurface(FRAME_ID)

            assertEquals(DirectDisplayStreamState.STREAMING, controller.model.state)
            assertEquals(0, scheduler.activeTaskCount)
            assertNull(scheduler.runNextOrNull())
            assertEquals(0, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies a cancelled timeout that races stop cannot mutate or recover the stale attempt.
     */
    @Test
    fun staleCancelledWatchdogActionCannotCrossStopBoundary() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val scheduler = FakeTimeoutScheduler()
        val controller = controller(gateway, timeoutScheduler = scheduler)
        try {
            negotiateThroughStartResponse(gateway, handle, controller)
            gateway.emitReadySucceeded(handle.readyCorrelation)
            controller.stop()

            assertEquals(2_000L, scheduler.forceRunOldest())
            assertEquals(DirectDisplayStreamState.STOPPED, controller.model.state)
            assertEquals(0, handle.requestFreshIdrCalls.get())
            assertEquals(1, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies local timeout scheduling failure tears down the waiting stream immediately.
     */
    @Test
    fun firstFrameWatchdogSchedulingFailureClosesStream() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val scheduler = FakeTimeoutScheduler(rejectScheduleNumber = 1)
        val controller = controller(gateway, timeoutScheduler = scheduler)
        try {
            negotiateThroughStartResponse(gateway, handle, controller)
            gateway.emitReadySucceeded(handle.readyCorrelation)

            assertEquals(DirectDisplayStreamState.FAILED, controller.model.state)
            assertEquals(
                DirectDisplayStreamFailure.VIDEO_PIPELINE_FAILED,
                controller.model.failure,
            )
            assertEquals(1, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies inability to arm the terminal stage after an accepted fresh-IDR request fails closed.
     */
    @Test
    fun firstFrameTerminalWatchdogSchedulingFailureClosesStream() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val scheduler = FakeTimeoutScheduler(rejectScheduleNumber = 2)
        val controller = controller(gateway, timeoutScheduler = scheduler)
        try {
            negotiateThroughStartResponse(gateway, handle, controller)
            gateway.emitReadySucceeded(handle.readyCorrelation)

            scheduler.runNext()

            assertEquals(1, handle.requestFreshIdrCalls.get())
            assertEquals(DirectDisplayStreamState.FAILED, controller.model.state)
            assertEquals(
                DirectDisplayStreamFailure.VIDEO_PIPELINE_FAILED,
                controller.model.failure,
            )
            assertEquals(1, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies failure to queue the watchdog's mandatory fresh-IDR request closes the attempt.
     */
    @Test
    fun firstFrameWatchdogFreshIdrQueueFailureClosesStream() {
        val handle = FakeHandle()
        handle.requestIdrCorrelation = null
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val scheduler = FakeTimeoutScheduler()
        val controller = controller(gateway, timeoutScheduler = scheduler)
        try {
            negotiateThroughStartResponse(gateway, handle, controller)
            gateway.emitReadySucceeded(handle.readyCorrelation)

            scheduler.runNext()

            assertEquals(DirectDisplayStreamState.FAILED, controller.model.state)
            assertEquals(
                DirectDisplayStreamFailure.LOCAL_REQUEST_REJECTED,
                controller.model.failure,
            )
            assertEquals(1, handle.requestFreshIdrCalls.get())
            assertEquals(1, handle.closeCalls.get())
            assertEquals(0, scheduler.activeTaskCount)
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies an exception while queuing watchdog recovery is contained and fails closed.
     */
    @Test
    fun firstFrameWatchdogFreshIdrExceptionClosesStream() {
        val handle = FakeHandle()
        handle.requestFreshIdrFailure = IllegalStateException("closed")
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val scheduler = FakeTimeoutScheduler()
        val controller = controller(gateway, timeoutScheduler = scheduler)
        try {
            negotiateThroughStartResponse(gateway, handle, controller)
            gateway.emitReadySucceeded(handle.readyCorrelation)

            scheduler.runNext()

            assertEquals(DirectDisplayStreamState.FAILED, controller.model.state)
            assertEquals(
                DirectDisplayStreamFailure.LOCAL_REQUEST_REJECTED,
                controller.model.failure,
            )
            assertEquals(1, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies predicted-frame decoder drops use normal coalescing and a decoder-submitted key
     * frame confirms recovery without treating the ordinary no-outstanding case as failure.
     */
    @Test
    fun predictedDropsRequestCoalescedRecoveryAndKeySubmissionConfirmsBestEffort() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val videoConsumer =
            FakeVideoConsumer(
                submitResult = DirectDisplayVideoSubmitResult.AWAITING_KEY_FRAME,
            )
        val controller = controller(gateway, videoConsumer = videoConsumer)
        try {
            val startResponse = negotiateThroughStartResponse(gateway, handle, controller)
            gateway.emitReadySucceeded(handle.readyCorrelation)

            repeat(2) { index ->
                gateway.emitVideoAccessUnit(
                    byteArrayOf(0, 0, 0, 1, 0x41, index.toByte()),
                    frameId = FRAME_ID + index,
                    keyFrame = false,
                    codecConfigurationGeneration =
                        startResponse.video.codecConfigurationGeneration,
                )
            }

            assertEquals(2, handle.requestIdrCalls.get())
            assertEquals(0, handle.requestFreshIdrCalls.get())
            controller.onKeyFrameSubmitted(FRAME_ID + 2)
            assertEquals(1, handle.confirmVideoRecoveryCalls.get())
            assertEquals(FRAME_ID + 2, handle.confirmedRecoveryFrameId)
            assertEquals(DirectDisplayStreamState.WAITING_FOR_VIDEO, controller.model.state)
            assertEquals(0, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies rejection of a received key frame proves the prior Host promise insufficient and
     * therefore selects the fresh-IDR API.
     */
    @Test
    fun rejectedKeyFrameRequestsFreshIdr() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val videoConsumer =
            FakeVideoConsumer(
                submitResult = DirectDisplayVideoSubmitResult.OVERFLOW,
            )
        val controller = controller(gateway, videoConsumer = videoConsumer)
        try {
            val startResponse = negotiateThroughStartResponse(gateway, handle, controller)
            gateway.emitReadySucceeded(handle.readyCorrelation)

            gateway.emitVideoAccessUnit(
                byteArrayOf(0, 0, 0, 1, 0x65),
                frameId = FRAME_ID,
                keyFrame = true,
                codecConfigurationGeneration =
                    startResponse.video.codecConfigurationGeneration,
            )

            assertEquals(0, handle.requestIdrCalls.get())
            assertEquals(1, handle.requestFreshIdrCalls.get())
            assertEquals(0, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies a legal Host REQUEST_IDR rejection is terminal while a successful typed response
     * remains a no-op until decoder confirmation.
     */
    @Test
    fun requestIdrTypedResultIsValidatedAndFailureCloses() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val controller = controller(gateway)
        try {
            negotiateThroughStartResponse(gateway, handle, controller)
            gateway.emitReadySucceeded(handle.readyCorrelation)
            val ready = requireNotNull(handle.readyRequest)
            val sessionId = ready.copySessionId()
            val request =
                try {
                    RequestIdrRequest(
                        sessionId,
                        0,
                        QuicVideoRepair.IDR,
                    )
                } finally {
                    sessionId.fill(0)
                }
            gateway.emitRequestIdrSucceeded(
                request,
                RequestIdrResponse(44, QuicVideoRepair.IDR),
            )
            assertEquals(0, handle.closeCalls.get())

            gateway.emitRequestIdrFailed(
                request,
                45,
                ProtocolV1FailureStatus.CONFLICT,
            )

            assertEquals(DirectDisplayStreamState.FAILED, controller.model.state)
            assertEquals(DirectDisplayStreamFailure.VIDEO_PIPELINE_FAILED, controller.model.failure)
            assertEquals(ProtocolV1FailureStatus.CONFLICT, controller.model.protocolStatus)
            assertEquals(1, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies every rejected decoder configuration prevents SESSION_READY and fails with the
     * decoder-specific category.
     */
    @Test
    fun decoderConfigurationFailureClosesBeforeSessionReady() {
        val failures =
            listOf(
                DirectDisplayVideoConfigureResult.UNSUPPORTED,
                DirectDisplayVideoConfigureResult.CONFLICT,
                DirectDisplayVideoConfigureResult.CLOSED,
            )
        for (configureResult in failures) {
            val handle = FakeHandle()
            val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
            val videoConsumer = FakeVideoConsumer(configureResult = configureResult)
            val controller = controller(gateway, videoConsumer = videoConsumer)
            try {
                negotiateThroughStartResponse(gateway, handle, controller)

                assertEquals(1, videoConsumer.configureCalls.get())
                assertEquals(0, handle.readyRequests.get())
                assertNull(handle.readyRequest)
                assertEquals(DirectDisplayStreamState.FAILED, controller.model.state)
                assertEquals(
                    DirectDisplayStreamFailure.VIDEO_DECODER_FAILED,
                    controller.model.failure,
                )
                assertEquals(1, handle.closeCalls.get())
            } finally {
                controller.close()
            }
        }
    }

    /**
     * Verifies a backend-ready callback racing configure return is reconciled exactly once.
     */
    @Test
    fun synchronousDecoderReadyWaitsForConfigureAdmission() {
        val operations = ArrayList<String>()
        val handle = FakeHandle(operations)
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val videoConsumer = FakeVideoConsumer(operations = operations)
        val controller = controller(gateway, videoConsumer = videoConsumer)
        videoConsumer.onConfigure = controller::onVideoConfigurationReady
        try {
            val startResponse = negotiateThroughStartResponse(gateway, handle, controller)

            assertTrue(videoConsumer.configuredVideo === startResponse.video)
            assertEquals(listOf("configure", "session-ready"), operations)
            assertEquals(1, handle.readyRequests.get())
            assertEquals(
                DirectDisplayStreamState.CONFIRMING_SESSION,
                controller.model.state,
            )
            assertEquals(0, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies decoder readiness is bound to the exact accepted configuration instance.
     */
    @Test
    fun differentDecoderReadyConfigurationFailsClosed() {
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
            val request = requireNotNull(handle.startRequest)
            val accepted = response(handle.startCorrelation)
            gateway.emitStartSucceeded(request, accepted)
            val equalButDifferent = response(handle.startCorrelation).video

            controller.onVideoConfigurationReady(equalButDifferent)

            assertEquals(DirectDisplayStreamState.FAILED, controller.model.state)
            assertEquals(
                DirectDisplayStreamFailure.PROTOCOL_FAILED,
                controller.model.failure,
            )
            assertEquals(0, handle.readyRequests.get())
            assertEquals(1, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies every terminal access-unit rejection closes the session with the pipeline-specific
     * category.
     */
    @Test
    fun videoSubmissionFailureClosesWithPipelineCategory() {
        val failures =
            listOf(
                DirectDisplayVideoSubmitResult.NOT_CONFIGURED,
                DirectDisplayVideoSubmitResult.INVALID_ACCESS_UNIT,
                DirectDisplayVideoSubmitResult.ACCESS_UNIT_TOO_LARGE,
                DirectDisplayVideoSubmitResult.GENERATION_MISMATCH,
                DirectDisplayVideoSubmitResult.CLOSED,
            )
        for (submitResult in failures) {
            val handle = FakeHandle()
            val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
            val videoConsumer = FakeVideoConsumer(submitResult = submitResult)
            val controller = controller(gateway, videoConsumer = videoConsumer)
            try {
                val startResponse = negotiateThroughStartResponse(gateway, handle, controller)
                gateway.emitReadySucceeded(handle.readyCorrelation)
                gateway.emitVideoAccessUnit(
                    byteArrayOf(0, 0, 0, 1, 0x41),
                    frameId = FRAME_ID,
                    keyFrame = false,
                    codecConfigurationGeneration =
                        startResponse.video.codecConfigurationGeneration,
                )

                assertEquals(1, videoConsumer.submitCalls.get())
                assertEquals(DirectDisplayStreamState.FAILED, controller.model.state)
                assertEquals(
                    DirectDisplayStreamFailure.VIDEO_PIPELINE_FAILED,
                    controller.model.failure,
                )
                assertEquals(1, handle.closeCalls.get())
            } finally {
                controller.close()
            }
        }
    }

    /**
     * Verifies a decoder failure linearized before its listener callback retains the more precise
     * decoder category when the next access unit observes it.
     */
    @Test
    fun videoSubmissionDecoderFailureClosesWithDecoderCategory() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val videoConsumer =
            FakeVideoConsumer(
                submitResult = DirectDisplayVideoSubmitResult.DECODER_FAILED,
            )
        val controller = controller(gateway, videoConsumer = videoConsumer)
        try {
            val startResponse =
                negotiateThroughStartResponse(gateway, handle, controller)
            gateway.emitReadySucceeded(handle.readyCorrelation)
            gateway.emitVideoAccessUnit(
                byteArrayOf(0, 0, 0, 1, 0x41),
                frameId = FRAME_ID,
                keyFrame = false,
                codecConfigurationGeneration =
                    startResponse.video.codecConfigurationGeneration,
            )

            assertEquals(1, videoConsumer.submitCalls.get())
            assertEquals(DirectDisplayStreamState.FAILED, controller.model.state)
            assertEquals(
                DirectDisplayStreamFailure.VIDEO_DECODER_FAILED,
                controller.model.failure,
            )
            assertEquals(1, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies bounded decoder backpressure drops Video without releasing the selected Host.
     */
    @Test
    fun videoSubmissionOverflowRemainsRecoverable() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val videoConsumer =
            FakeVideoConsumer(
                submitResult = DirectDisplayVideoSubmitResult.OVERFLOW,
            )
        val controller = controller(gateway, videoConsumer = videoConsumer)
        try {
            val startResponse = negotiateThroughStartResponse(gateway, handle, controller)
            gateway.emitReadySucceeded(handle.readyCorrelation)
            gateway.emitVideoAccessUnit(
                byteArrayOf(0, 0, 0, 1, 0x41),
                frameId = FRAME_ID,
                keyFrame = false,
                codecConfigurationGeneration =
                    startResponse.video.codecConfigurationGeneration,
            )

            assertEquals(1, videoConsumer.submitCalls.get())
            assertEquals(DirectDisplayStreamState.WAITING_FOR_VIDEO, controller.model.state)
            assertNull(controller.model.failure)
            assertEquals(0, handle.closeCalls.get())
        } finally {
            controller.close()
        }
        assertEquals(1, handle.closeCalls.get())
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
     * @return Exact successful Host proposal.
     */
    private fun negotiateThroughStartResponse(
        gateway: FakeGateway,
        handle: FakeHandle,
        controller: DirectDisplayStreamController,
    ): StartSessionResponse {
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
        val startResponse = response(handle.startCorrelation)
        gateway.emitStartSucceeded(request, startResponse)
        if (controller.model.state == DirectDisplayStreamState.INITIALIZING_DECODER) {
            controller.onVideoConfigurationReady(startResponse.video)
        }
        return startResponse
    }

    /**
     * Construct one canonical touch update for controller-routing tests.
     *
     * @param phase Touch lifecycle phase.
     * @param contactId Opaque contact identifier.
     * @return Immutable normalized update.
     */
    private fun touchUpdate(
        phase: DirectDisplayTouchPhase,
        contactId: Long,
    ): DirectDisplayTouchUpdate =
        DirectDisplayTouchUpdate(
            phase,
            if (phase == DirectDisplayTouchPhase.CANCEL) {
                DirectDisplayTouchContact.cancelled(contactId)
            } else {
                DirectDisplayTouchContact(
                    contactId = contactId,
                    normalizedX = 100,
                    normalizedY = 200,
                    normalizedPressure = 300,
                    normalizedMajor = 400,
                    normalizedMinor = 200,
                    rotationCentidegrees = -250,
                )
            },
        )

    /**
     * Construct the standard controller fixture.
     *
     * @param gateway Fake runtime boundary.
     * @param models Optional state collector.
     * @param videoConsumer Recording or policy-selected decoder boundary.
     * @return Controller under test.
     */
    private fun controller(
        gateway: FakeGateway,
        models: MutableList<DirectDisplayStreamModel> = ArrayList(),
        videoConsumer: DirectDisplayVideoConsumer = FakeVideoConsumer(),
        timeoutScheduler: DirectDisplayStreamTimeoutScheduler = FakeTimeoutScheduler(),
    ): DirectDisplayStreamController =
        DirectDisplayStreamController(
            gateway,
            DirectDisplayLaunchTarget(
                HOST_ID_TEXT,
                DISPLAY_ID,
                CATALOG_REVISION,
            ),
            VIDEO_PREFERENCES,
            videoConsumer,
            timeoutScheduler,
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

        fun emitRequestIdrSucceeded(
            request: RequestIdrRequest,
            response: RequestIdrResponse,
        ) {
            listener?.onEvent(
                StreamingSessionEvent.RequestIdrSucceeded(
                    HOST_ID_TEXT,
                    GENERATION,
                    request,
                    response,
                ),
            )
        }

        fun emitRequestIdrFailed(
            request: RequestIdrRequest,
            correlationId: Long,
            status: ProtocolV1FailureStatus,
        ) {
            listener?.onEvent(
                StreamingSessionEvent.RequestIdrRequestFailed(
                    HOST_ID_TEXT,
                    GENERATION,
                    request,
                    correlationId,
                    status,
                ),
            )
        }

        /**
         * Emit one complete native-reassembled Video access unit.
         *
         * @param accessUnit Exact independently owned Annex-B bytes.
         * @param frameId Nonzero protocol frame identifier.
         * @param keyFrame Whether the access unit is independently decodable.
         * @param codecConfigurationGeneration Exact active configuration generation.
         */
        fun emitVideoAccessUnit(
            accessUnit: ByteArray,
            frameId: Long,
            keyFrame: Boolean,
            codecConfigurationGeneration: Long,
        ) {
            listener?.onEvent(
                StreamingSessionEvent.VideoAccessUnit(
                    HOST_ID_TEXT,
                    GENERATION,
                    accessUnit,
                    keyFrame,
                    frameId,
                    codecConfigurationGeneration,
                ),
            )
        }
    }

    /**
     * Recording typed handle.
     */
    private class FakeHandle(
        private val operations: MutableList<String>? = null,
    ) : StreamingSessionHandle {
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
        val requestIdrCalls = AtomicInteger()
        val requestFreshIdrCalls = AtomicInteger()
        val confirmVideoRecoveryCalls = AtomicInteger()
        val touchUpdates = ArrayList<DirectDisplayTouchUpdate>()
        val closeCalls = AtomicInteger()
        var startRequest: StartSessionRequest? = null
        var readyRequest: SessionReadyRequest? = null
        var onDisplayRequest: (() -> Unit)? = null
        var onStartRequest: ((StartSessionRequest) -> Unit)? = null
        var onReadyRequest: (() -> Unit)? = null
        var requestIdrCorrelation: Long? = 44L
        var requestFreshIdrFailure: RuntimeException? = null
        var confirmedRecoveryFrameId = 0L
        var touchSubmitResult = DirectDisplayInputSubmitResult.ACCEPTED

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
            operations?.add("session-ready")
            readyRequests.incrementAndGet()
            readyRequest = request
            onReadyRequest?.invoke()
            return readyCorrelation
        }

        override fun requestIdr(): Long? {
            requestIdrCalls.incrementAndGet()
            return requestIdrCorrelation
        }

        override fun requestFreshIdr(): Long? {
            requestFreshIdrCalls.incrementAndGet()
            requestFreshIdrFailure?.let { throw it }
            return requestIdrCorrelation
        }

        override fun confirmVideoRecovery(frameId: Long): Boolean {
            confirmVideoRecoveryCalls.incrementAndGet()
            confirmedRecoveryFrameId = frameId
            return false
        }

        override fun sendDirectDisplayTouch(
            update: DirectDisplayTouchUpdate,
        ): DirectDisplayInputSubmitResult {
            touchUpdates.add(update)
            return touchSubmitResult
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

    /**
     * Recording decoder boundary with explicit configure and submission dispositions.
     *
     * @param configureResult Result returned for every configuration.
     * @param submitResult Result returned for every access unit.
     * @param operations Optional ordering trace shared with the Control handle.
     */
    private class FakeVideoConsumer(
        private val configureResult: DirectDisplayVideoConfigureResult =
            DirectDisplayVideoConfigureResult.ACCEPTED,
        private val submitResult: DirectDisplayVideoSubmitResult =
            DirectDisplayVideoSubmitResult.ACCEPTED,
        private val operations: MutableList<String>? = null,
        override val maximumAccessUnitBytes: Int =
            DirectDisplayVideoDecoderLimits.DEFAULT_MAXIMUM_ACCESS_UNIT_BYTES,
    ) : DirectDisplayVideoConsumer {
        val configureCalls = AtomicInteger()
        val submitCalls = AtomicInteger()
        var configuredVideo: AcceptedVideoConfiguration? = null
        var submittedAccessUnit = ByteArray(0)
        var submittedFrameId = 0L
        var submittedKeyFrame = false
        var submittedCodecConfigurationGeneration = 0L
        var onConfigure: ((AcceptedVideoConfiguration) -> Unit)? = null

        override fun configure(
            configuration: AcceptedVideoConfiguration,
        ): DirectDisplayVideoConfigureResult {
            operations?.add("configure")
            configureCalls.incrementAndGet()
            configuredVideo = configuration
            onConfigure?.invoke(configuration)
            return configureResult
        }

        override fun submitAccessUnit(
            accessUnit: ByteArray,
            frameId: Long,
            keyFrame: Boolean,
            codecConfigurationGeneration: Long,
        ): DirectDisplayVideoSubmitResult {
            submitCalls.incrementAndGet()
            submittedAccessUnit = accessUnit.clone()
            submittedFrameId = frameId
            submittedKeyFrame = keyFrame
            submittedCodecConfigurationGeneration = codecConfigurationGeneration
            accessUnit.fill(0)
            return submitResult
        }
    }

    /**
     * Deterministic non-inline timeout scheduler.
     */
    private class FakeTimeoutScheduler(
        private val rejectScheduleNumber: Int? = null,
    ) : DirectDisplayStreamTimeoutScheduler {
        private val tasks = ArrayList<ScheduledTask>()
        private var scheduleCalls = 0

        /** Number of scheduled actions that remain eligible to run. */
        val activeTaskCount: Int
            get() = tasks.count { !it.cancelled && !it.ran }

        override fun schedule(
            delayMillis: Long,
            action: () -> Unit,
        ): Closeable? {
            require(delayMillis > 0L)
            scheduleCalls++
            if (scheduleCalls == rejectScheduleNumber) {
                return null
            }
            val task = ScheduledTask(delayMillis, action)
            tasks.add(task)
            return Closeable {
                task.cancelled = true
            }
        }

        /**
         * Run the oldest active action.
         *
         * @return Its configured delay.
         */
        fun runNext(): Long = checkNotNull(runNextOrNull())

        /**
         * Run the oldest active action when present.
         *
         * @return Its configured delay, or `null` when every action is cancelled or consumed.
         */
        fun runNextOrNull(): Long? {
            val task = tasks.firstOrNull { !it.cancelled && !it.ran } ?: return null
            task.ran = true
            task.action()
            return task.delayMillis
        }

        /**
         * Invoke the oldest scheduled action even when cancellation already won.
         *
         * @return Its configured delay.
         */
        fun forceRunOldest(): Long {
            val task = tasks.first { !it.ran }
            task.ran = true
            task.action()
            return task.delayMillis
        }

        /**
         * One deterministic scheduled action.
         *
         * @property delayMillis Configured positive delay.
         * @property action Deferred non-inline action.
         */
        private data class ScheduledTask(
            val delayMillis: Long,
            val action: () -> Unit,
            var cancelled: Boolean = false,
            var ran: Boolean = false,
        )
    }

    private companion object {
        val HOST_ID = ByteArray(16) { (it + 1).toByte() }
        const val HOST_ID_TEXT = "01020304-0506-0708-090a-0b0c0d0e0f10"
        val DISPLAY_ID = displayId(1)
        const val CATALOG_REVISION = 9L
        const val GENERATION = 17L
        const val FRAME_ID = 73L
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
