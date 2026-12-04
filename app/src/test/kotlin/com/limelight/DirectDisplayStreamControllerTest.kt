package com.limelight

import com.limelight.nvstream.quic.AcceptedVideoConfiguration
import com.limelight.nvstream.quic.DisplayCatalogSnapshot
import com.limelight.nvstream.quic.PairedHostEndpoint
import com.limelight.nvstream.quic.PrepareSessionReplacementResponse
import com.limelight.nvstream.quic.ProtocolV1FailureStatus
import com.limelight.nvstream.quic.QuicDisplayTarget
import com.limelight.nvstream.quic.QuicVideoChroma
import com.limelight.nvstream.quic.QuicVideoCodec
import com.limelight.nvstream.quic.QuicVideoDynamicRange
import com.limelight.nvstream.quic.QuicVideoRepair
import com.limelight.nvstream.quic.RequestIdrRequest
import com.limelight.nvstream.quic.RequestIdrResponse
import com.limelight.nvstream.quic.SessionReadyRequest
import com.limelight.nvstream.quic.SessionReplacementLocalFailureReason
import com.limelight.nvstream.quic.SessionReplacementStage
import com.limelight.nvstream.quic.StartSessionRequest
import com.limelight.nvstream.quic.StartSessionResponse
import com.limelight.nvstream.quic.StreamingAdmissionResponse
import com.limelight.nvstream.quic.StreamingConnectionFailure
import com.limelight.nvstream.quic.StreamingRouteCoordinates
import com.limelight.nvstream.quic.StreamingSessionEvent
import com.limelight.nvstream.quic.StreamingSessionHandle
import com.limelight.nvstream.quic.StreamingSessionListener
import com.limelight.nvstream.quic.StreamingSessionSnapshot
import com.limelight.nvstream.quic.StreamingSessionStartResult
import com.limelight.nvstream.quic.StreamingSessionState
import com.limelight.nvstream.quic.audio.DirectDisplayAudioProfile
import com.limelight.nvstream.quic.audio.DirectDisplayAudioReplacementResult
import com.limelight.nvstream.quic.audio.DirectDisplayAudioSink
import com.limelight.nvstream.quic.audio.DirectDisplayAudioStartResult
import com.limelight.nvstream.quic.audio.DirectDisplayAudioSubmitResult
import com.limelight.nvstream.quic.input.DirectDisplayInputSubmitResult
import com.limelight.nvstream.quic.input.DirectDisplayKeyUpdate
import com.limelight.nvstream.quic.input.DirectDisplayPointerUpdate
import com.limelight.nvstream.quic.input.DirectDisplayPointerPosition
import com.limelight.nvstream.quic.input.DirectDisplayTouchContact
import com.limelight.nvstream.quic.input.DirectDisplayTouchPhase
import com.limelight.nvstream.quic.input.DirectDisplayTouchUpdate
import com.limelight.nvstream.quic.video.DirectDisplayVideoConfigureResult
import com.limelight.nvstream.quic.video.DirectDisplayVideoDecoderLimits
import com.limelight.nvstream.quic.video.DirectDisplayVideoReplacementCommitResult
import com.limelight.nvstream.quic.video.DirectDisplayVideoReplacementPrepareResult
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
                DirectDisplayStreamState.INITIALIZING_MEDIA,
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

    @Test
    fun committedScreenReplacementColdHandoffsMediaWithoutClosingConnection() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val videoConsumer = FakeVideoConsumer()
        val audioConsumer = FakeAudioConsumer()
        val presented = mutableListOf<DirectDisplayLaunchTarget>()
        val controller =
            controller(
                gateway,
                videoConsumer = videoConsumer,
                audioConsumer = audioConsumer,
                onDisplayPresented = presented::add,
            )
        val replacementDisplayId = displayId(2)
        try {
            val predecessor =
                negotiateAudioThroughSessionReady(gateway, handle, controller)
            controller.onFirstFrameReleasedToSurface(1)
            assertEquals(DirectDisplayStreamState.STREAMING, controller.model.state)

            assertTrue(controller.loadReplacementScreens())
            assertEquals(2, handle.displayRequests.get())
            gateway.emitCatalog(
                DisplayCatalogSnapshot(
                    handle.displayCorrelation,
                    CATALOG_REVISION + 1,
                    listOf(
                        display(DISPLAY_ID, "Current", primary = true),
                        display(replacementDisplayId, "Studio monitor", primary = false),
                    ),
                ),
            )
            assertEquals(
                DirectDisplayReplacementState.CHOOSING_SCREEN,
                controller.model.replacementState,
            )
            assertEquals(2, controller.model.replacementScreens.size)

            assertTrue(controller.replaceScreen(replacementDisplayId))
            val successorRequest = requireNotNull(handle.replacementStartRequest)
            assertArrayEquals(replacementDisplayId, successorRequest.copyDisplayId())
            assertEquals(CATALOG_REVISION + 1, successorRequest.catalogRevision)
            val successor =
                response(
                    handle.replacementPrepareCorrelation,
                    sessionSeed = 9,
                    sessionWireId = 4,
                    mediaEpoch = 1,
                    codecConfigurationGeneration = 2,
                )
            val preparation =
                PrepareSessionReplacementResponse(
                    handle.replacementPrepareCorrelation,
                    ByteArray(16).also { it[0] = 10 },
                    successor,
                    15_000,
                )
            gateway.emitReplacementPrepared(successorRequest, preparation)
            assertEquals(1, videoConsumer.replacementPrepareCalls.get())
            assertEquals(1, handle.replacementCommitCalls.get())
            assertEquals(
                DirectDisplayReplacementState.COMMITTING_SESSION,
                controller.model.replacementState,
            )
            val successorReady = requireNotNull(handle.replacementReadyRequest)
            assertTrue(successorReady.matches(successor))

            videoConsumer.submitResult = DirectDisplayVideoSubmitResult.RETRY_KEY_FRAME
            gateway.emitVideoAccessUnit(
                byteArrayOf(0, 0, 0, 1, 0x41),
                frameId = 2,
                keyFrame = false,
                codecConfigurationGeneration = predecessor.video.codecConfigurationGeneration,
            )
            assertEquals(0, handle.requestFreshIdrCalls.get())
            videoConsumer.submitResult = DirectDisplayVideoSubmitResult.ACCEPTED
            gateway.emitReplacementCommitted(
                predecessor,
                preparation,
                successorReady,
                handle.replacementCommitCorrelation,
            )
            assertEquals(1, videoConsumer.replacementCommitCalls.get())
            assertEquals(1, audioConsumer.replacementResetCalls.get())
            assertEquals(DirectDisplayStreamState.WAITING_FOR_VIDEO, controller.model.state)
            assertEquals("Studio monitor", controller.model.screenLabel)
            assertArrayEquals(DISPLAY_ID, presented.single().copyDisplayId())
            assertTrue(controller.model.acceptedVideo === successor.video)
            assertTrue(controller.model.sessionReady === successorReady)
            assertEquals(0, handle.closeCalls.get())

            controller.onVideoConfigurationReady(successor.video)
            gateway.emitVideoAccessUnit(
                byteArrayOf(0, 0, 0, 1, 0x65),
                frameId = 1,
                keyFrame = true,
                codecConfigurationGeneration = 2,
            )
            assertEquals(1L, videoConsumer.submittedFrameId)
            assertEquals(2L, videoConsumer.submittedCodecConfigurationGeneration)
            controller.onFirstFrameReleasedToSurface(1)
            assertEquals(DirectDisplayStreamState.STREAMING, controller.model.state)
            assertArrayEquals(replacementDisplayId, presented.last().copyDisplayId())

            gateway.emitState(StreamingSessionState.CLOSED)
            assertTrue(controller.start())
            gateway.emitState(StreamingSessionState.READY)
            gateway.emitCatalog(DisplayCatalogSnapshot(handle.displayCorrelation, CATALOG_REVISION + 2, listOf(
                display(DISPLAY_ID, "Primary", primary = true),
                display(replacementDisplayId, "Studio monitor", primary = false),
            )))
            val resumed = requireNotNull(handle.startRequest)
            assertArrayEquals(replacementDisplayId, resumed.copyDisplayId())
            assertEquals(CATALOG_REVISION + 2, resumed.catalogRevision)
        } finally {
            controller.close()
        }
    }

    @Test
    fun switchingToVirtualDisplayUsesTheCurrentPanelMode() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val initialMode = ClientDisplayMode(1080, 2340, 60f)
        val controller = controller(gateway, videoPreferences = VIDEO_PREFERENCES.copy(clientMode = initialMode))
        val id = displayId(2)
        val offer = QuicDisplayTarget(id, "Virtual".toByteArray(), 0, 0, 0, 0, 0, 0, QuicDisplayTarget.FLAG_VIRTUAL)
        try {
            negotiateThroughStartResponse(gateway, handle, controller)
            gateway.emitReadySucceeded(handle.readyCorrelation)
            controller.onFirstFrameReleasedToSurface(1)
            assertTrue(controller.loadReplacementScreens())
            gateway.emitCatalog(DisplayCatalogSnapshot(handle.displayCorrelation, CATALOG_REVISION + 1,
                listOf(offer), DisplayCatalogSnapshot.EXT_VIRTUAL_DISPLAY))
            assertFalse(controller.replaceScreen(id))
            assertTrue(controller.replaceScreen(id, ClientDisplayMode(2340, 1080, 120f)))
            val request = requireNotNull(handle.replacementStartRequest)
            assertEquals(2340, request.width)
            assertEquals(1080, request.height)
            assertEquals(120L, request.frameRateNumerator)
            assertEquals(1L, request.frameRateDenominator)
        } finally {
            controller.close()
        }
    }

    @Test
    fun resumeVirtualDisplayInFreshCatalogUsesCurrentPhoneModeAndRequiresTheSameOffer() {
        val virtualId = displayId(2)
        val offer = QuicDisplayTarget(virtualId, "Virtual".toByteArray(), 0, 0, 0, 0, 0, 0, QuicDisplayTarget.FLAG_VIRTUAL)
        val primary = display(DISPLAY_ID, "Desktop", primary = true)
        for (available in listOf(true, false)) {
            val handle = FakeHandle()
            val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
            val controller = controller(gateway, target = DirectDisplayLaunchTarget(HOST_ID_TEXT, virtualId, null),
                videoPreferences = VIDEO_PREFERENCES.copy(clientMode = ClientDisplayMode(1080, 2340, 120f)))
            try {
                controller.start()
                gateway.emitState(StreamingSessionState.READY)
                gateway.emitCatalog(DisplayCatalogSnapshot(handle.displayCorrelation, 99,
                    if (available) listOf(primary, offer) else listOf(primary), DisplayCatalogSnapshot.EXT_VIRTUAL_DISPLAY))
                if (available) {
                    val request = requireNotNull(handle.startRequest)
                    assertArrayEquals(virtualId, request.copyDisplayId())
                    assertEquals(99L, request.catalogRevision)
                    assertEquals(1080, request.width)
                    assertEquals(2340, request.height)
                    assertEquals(120L, request.frameRateNumerator)
                } else {
                    assertNull(handle.startRequest)
                    assertEquals(DirectDisplayStreamFailure.SCREEN_UNAVAILABLE, controller.model.failure)
                }
            } finally {
                controller.close()
            }
        }
    }

    @Test
    fun unsupportedPreparedScreenIsCancelledWhilePredecessorKeepsStreaming() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val videoConsumer = FakeVideoConsumer()
        val controller = controller(gateway, videoConsumer = videoConsumer)
        val replacementDisplayId = displayId(3)
        try {
            val predecessor = negotiateThroughStartResponse(gateway, handle, controller)
            gateway.emitReadySucceeded(handle.readyCorrelation)
            controller.onFirstFrameReleasedToSurface(1)
            videoConsumer.replacementPrepareResult =
                DirectDisplayVideoReplacementPrepareResult.UNSUPPORTED

            assertTrue(controller.loadReplacementScreens())
            gateway.emitCatalog(
                DisplayCatalogSnapshot(
                    handle.displayCorrelation,
                    CATALOG_REVISION + 1,
                    listOf(display(replacementDisplayId, "Unsupported", primary = false)),
                ),
            )
            assertTrue(controller.replaceScreen(replacementDisplayId))
            val successorRequest = requireNotNull(handle.replacementStartRequest)
            val successor =
                response(
                    handle.replacementPrepareCorrelation,
                    sessionSeed = 11,
                    sessionWireId = 5,
                    mediaEpoch = 1,
                    codecConfigurationGeneration = 2,
                )
            val preparation =
                PrepareSessionReplacementResponse(
                    handle.replacementPrepareCorrelation,
                    ByteArray(16).also { it[0] = 12 },
                    successor,
                    15_000,
                )
            gateway.emitReplacementPrepared(successorRequest, preparation)
            assertEquals(1, handle.replacementCancelCalls.get())
            assertEquals(
                DirectDisplayReplacementState.CANCELLING_SESSION,
                controller.model.replacementState,
            )

            gateway.emitReplacementCancelled(
                preparation,
                handle.replacementCancelCorrelation,
            )
            assertEquals(DirectDisplayStreamState.STREAMING, controller.model.state)
            assertEquals(
                DirectDisplayReplacementFailure.VIDEO_UNSUPPORTED,
                controller.model.replacementFailure,
            )
            assertTrue(controller.model.acceptedVideo === predecessor.video)
            assertEquals(0, videoConsumer.replacementCommitCalls.get())
            assertEquals(0, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    @Test
    fun inlineLocalCommitFailureCancelsPreparedSuccessorBeforeReturningToIdle() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val videoConsumer = FakeVideoConsumer()
        val controller = controller(gateway, videoConsumer = videoConsumer)
        try {
            val predecessor = negotiateThroughStartResponse(gateway, handle, controller)
            gateway.emitReadySucceeded(handle.readyCorrelation)
            controller.onFirstFrameReleasedToSurface(1)
            handle.onReplacementCommitRequest = {
                gateway.emitReplacementFailedLocally(
                    SessionReplacementStage.COMMIT,
                    requireNotNull(handle.replacementStartRequest),
                    handle.replacementCommitCorrelation,
                    SessionReplacementLocalFailureReason.MEDIA_RECEIVER_REJECTED,
                )
            }

            val preparation =
                prepareReplacementSuccessor(
                    gateway,
                    handle,
                    controller,
                    displayId(4),
                )

            assertEquals(1, handle.replacementCancelCalls.get())
            assertEquals(
                DirectDisplayReplacementState.CANCELLING_SESSION,
                controller.model.replacementState,
            )
            assertEquals(0, videoConsumer.replacementCancelCalls.get())
            assertTrue(controller.model.acceptedVideo === predecessor.video)

            gateway.emitReplacementCancelled(
                preparation,
                handle.replacementCancelCorrelation,
            )
            assertEquals(DirectDisplayReplacementState.IDLE, controller.model.replacementState)
            assertEquals(
                DirectDisplayReplacementFailure.LOCAL_TRANSACTION_REJECTED,
                controller.model.replacementFailure,
            )
            assertEquals(1, videoConsumer.replacementCancelCalls.get())
            assertEquals(0, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    @Test
    fun localCancelFailureRetainsOwnershipUntilActorExpiry() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val videoConsumer = FakeVideoConsumer()
        val controller = controller(gateway, videoConsumer = videoConsumer)
        try {
            val predecessor = negotiateThroughStartResponse(gateway, handle, controller)
            gateway.emitReadySucceeded(handle.readyCorrelation)
            controller.onFirstFrameReleasedToSurface(1)
            handle.onReplacementCommitRequest = {
                gateway.emitReplacementFailedLocally(
                    SessionReplacementStage.COMMIT,
                    requireNotNull(handle.replacementStartRequest),
                    handle.replacementCommitCorrelation,
                    SessionReplacementLocalFailureReason.CONTROL_SEND_REJECTED,
                )
            }
            handle.onReplacementCancelRequest = {
                gateway.emitReplacementFailedLocally(
                    SessionReplacementStage.CANCEL,
                    requireNotNull(handle.replacementStartRequest),
                    handle.replacementCancelCorrelation,
                    SessionReplacementLocalFailureReason.CONTROL_SEND_REJECTED,
                )
            }

            val preparation =
                prepareReplacementSuccessor(
                    gateway,
                    handle,
                    controller,
                    displayId(5),
                )

            assertEquals(
                DirectDisplayReplacementState.CANCELLING_SESSION,
                controller.model.replacementState,
            )
            assertEquals(0, videoConsumer.replacementCancelCalls.get())
            assertTrue(controller.model.acceptedVideo === predecessor.video)

            gateway.emitReplacementExpired(
                requireNotNull(handle.replacementStartRequest),
                preparation,
            )
            assertEquals(DirectDisplayReplacementState.IDLE, controller.model.replacementState)
            assertEquals(
                DirectDisplayReplacementFailure.LOCAL_TRANSACTION_REJECTED,
                controller.model.replacementFailure,
            )
            assertEquals(1, videoConsumer.replacementCancelCalls.get())
            assertEquals(0, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    @Test
    fun conflictingCommitRejectionNeedsNoRedundantCancellation() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val videoConsumer = FakeVideoConsumer()
        val controller = controller(gateway, videoConsumer = videoConsumer)
        try {
            val predecessor = negotiateThroughStartResponse(gateway, handle, controller)
            gateway.emitReadySucceeded(handle.readyCorrelation)
            controller.onFirstFrameReleasedToSurface(1)
            val preparation =
                prepareReplacementSuccessor(
                    gateway,
                    handle,
                    controller,
                    displayId(6),
                )

            gateway.emitReplacementCommitFailed(
                preparation,
                requireNotNull(handle.replacementReadyRequest),
                handle.replacementCommitCorrelation,
                ProtocolV1FailureStatus.CONFLICT,
            )

            assertEquals(DirectDisplayReplacementState.IDLE, controller.model.replacementState)
            assertEquals(
                DirectDisplayReplacementFailure.COMMIT_REJECTED,
                controller.model.replacementFailure,
            )
            assertEquals(
                ProtocolV1FailureStatus.CONFLICT,
                controller.model.replacementProtocolStatus,
            )
            assertEquals(0, handle.replacementCancelCalls.get())
            assertEquals(1, videoConsumer.replacementCancelCalls.get())
            assertTrue(controller.model.acceptedVideo === predecessor.video)
            assertEquals(0, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /** Verifies physical-keyboard edges reach only the SESSION_READY direct session. */
    @Test
    fun keyUpdatesRouteOnlyThroughActiveDirectSession() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val controller = controller(gateway)
        val down = DirectDisplayKeyUpdate(0x0007, 0x0004, true, 0)
        val up = DirectDisplayKeyUpdate(0x0007, 0x0004, false, 0)
        try {
            assertEquals(
                DirectDisplayInputSubmitResult.NOT_READY,
                controller.submitKeyUpdate(down),
            )
            negotiateThroughStartResponse(gateway, handle, controller)
            assertEquals(
                DirectDisplayInputSubmitResult.NOT_READY,
                controller.submitKeyUpdate(down),
            )

            gateway.emitReadySucceeded(handle.readyCorrelation)
            assertEquals(
                DirectDisplayInputSubmitResult.ACCEPTED,
                controller.submitKeyUpdate(down),
            )
            handle.keySubmitResult = DirectDisplayInputSubmitResult.FAILED
            assertEquals(
                DirectDisplayInputSubmitResult.FAILED,
                controller.submitKeyUpdate(up),
            )
            assertEquals(listOf(down, up), handle.keyUpdates)

            controller.stop()
            assertEquals(
                DirectDisplayInputSubmitResult.NOT_READY,
                controller.submitKeyUpdate(up),
            )
            assertEquals(listOf(down, up), handle.keyUpdates)
        } finally {
            controller.close()
        }
    }

    /** Verifies additive pointer scroll reaches only the SESSION_READY direct session. */
    @Test
    fun scrollUpdatesRouteOnlyThroughActiveDirectSession() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val controller = controller(gateway)
        val first = DirectDisplayPointerUpdate.Scroll(DirectDisplayPointerPosition(1000, 2000), 120, 0)
        val second = DirectDisplayPointerUpdate.Scroll(DirectDisplayPointerPosition(1000, 2000), -60, 15)
        try {
            assertEquals(
                DirectDisplayInputSubmitResult.NOT_READY,
                controller.submitPointerUpdate(first),
            )
            negotiateThroughStartResponse(gateway, handle, controller)
            assertEquals(
                DirectDisplayInputSubmitResult.NOT_READY,
                controller.submitPointerUpdate(first),
            )

            gateway.emitReadySucceeded(handle.readyCorrelation)
            assertEquals(
                DirectDisplayInputSubmitResult.ACCEPTED,
                controller.submitPointerUpdate(first),
            )
            handle.scrollSubmitResult = DirectDisplayInputSubmitResult.FAILED
            assertEquals(
                DirectDisplayInputSubmitResult.FAILED,
                controller.submitPointerUpdate(second),
            )
            assertEquals(listOf(first, second), handle.scrollUpdates)

            controller.stop()
            assertEquals(
                DirectDisplayInputSubmitResult.NOT_READY,
                controller.submitPointerUpdate(second),
            )
            assertEquals(listOf(first, second), handle.scrollUpdates)
        } finally {
            controller.close()
        }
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
                DirectDisplayStreamState.INITIALIZING_MEDIA,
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
            videoConsumer.submitResult = DirectDisplayVideoSubmitResult.RETRY_KEY_FRAME
            gateway.emitVideoAccessUnit(
                byteArrayOf(0, 0, 0, 1, 0x41),
                frameId = FRAME_ID + 2,
                keyFrame = false,
                codecConfigurationGeneration = startResponse.video.codecConfigurationGeneration,
            )
            assertEquals(1, handle.requestFreshIdrCalls.get())
            controller.onKeyFrameSubmitted(FRAME_ID + 3)
            assertEquals(1, handle.confirmVideoRecoveryCalls.get())
            assertEquals(FRAME_ID + 3, handle.confirmedRecoveryFrameId)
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
     * Verifies SESSION_READY remains gated when Video becomes ready before negotiated Audio.
     */
    @Test
    fun sessionReadyWaitsForVideoThenAudioReadiness() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val videoConsumer = FakeVideoConsumer()
        val audioConsumer = FakeAudioConsumer()
        val controller =
            controller(
                gateway,
                videoConsumer = videoConsumer,
                audioConsumer = audioConsumer,
            )
        try {
            val startResponse =
                negotiateThroughStartResponse(
                    gateway,
                    handle,
                    controller,
                    StreamingAdmissionResponse.CAPABILITY_AUDIO_DATAGRAM,
                    reportVideoReady = false,
                )

            assertEquals(1, audioConsumer.startCalls.get())
            assertEquals(1, videoConsumer.configureCalls.get())
            assertEquals(0, handle.readyRequests.get())
            assertEquals(DirectDisplayStreamState.INITIALIZING_MEDIA, controller.model.state)

            controller.onVideoConfigurationReady(startResponse.video)
            assertEquals(0, handle.readyRequests.get())
            assertEquals(DirectDisplayStreamState.INITIALIZING_MEDIA, controller.model.state)

            controller.onAudioPlaybackReady()
            assertEquals(1, handle.readyRequests.get())
            assertEquals(DirectDisplayStreamState.CONFIRMING_SESSION, controller.model.state)
            assertEquals(0, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies SESSION_READY remains gated when negotiated Audio becomes ready before Video.
     */
    @Test
    fun sessionReadyWaitsForAudioThenVideoReadiness() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val videoConsumer = FakeVideoConsumer()
        val audioConsumer = FakeAudioConsumer()
        val controller =
            controller(
                gateway,
                videoConsumer = videoConsumer,
                audioConsumer = audioConsumer,
            )
        try {
            val startResponse =
                negotiateThroughStartResponse(
                    gateway,
                    handle,
                    controller,
                    StreamingAdmissionResponse.CAPABILITY_AUDIO_DATAGRAM,
                    reportVideoReady = false,
                )

            controller.onAudioPlaybackReady()
            assertEquals(0, handle.readyRequests.get())
            assertEquals(DirectDisplayStreamState.INITIALIZING_MEDIA, controller.model.state)

            controller.onVideoConfigurationReady(startResponse.video)
            assertEquals(1, handle.readyRequests.get())
            assertEquals(DirectDisplayStreamState.CONFIRMING_SESSION, controller.model.state)
            assertEquals(0, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies synchronous Audio and Video callbacks cannot outrun their start admissions.
     */
    @Test
    fun synchronousMediaReadyCallbacksWaitForInitializationAdmission() {
        val operations = ArrayList<String>()
        val handle = FakeHandle(operations)
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val videoConsumer = FakeVideoConsumer(operations = operations)
        val audioConsumer = FakeAudioConsumer(operations = operations)
        val controller =
            controller(
                gateway,
                videoConsumer = videoConsumer,
                audioConsumer = audioConsumer,
            )
        audioConsumer.onStart = controller::onAudioPlaybackReady
        videoConsumer.onConfigure = controller::onVideoConfigurationReady
        try {
            negotiateThroughStartResponse(
                gateway,
                handle,
                controller,
                StreamingAdmissionResponse.CAPABILITY_AUDIO_DATAGRAM,
            )

            assertEquals(listOf("audio-start", "configure", "session-ready"), operations)
            assertEquals(1, audioConsumer.startCalls.get())
            assertEquals(1, videoConsumer.configureCalls.get())
            assertEquals(1, handle.readyRequests.get())
            assertEquals(DirectDisplayStreamState.CONFIRMING_SESSION, controller.model.state)
            assertEquals(0, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies a non-mutual Audio capability leaves the established Video-only barrier unchanged.
     */
    @Test
    fun nonMutualAudioCapabilitySkipsPlaybackBarrier() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val videoConsumer = FakeVideoConsumer()
        val audioConsumer = FakeAudioConsumer()
        val controller =
            controller(
                gateway,
                videoConsumer = videoConsumer,
                audioConsumer = audioConsumer,
            )
        try {
            val startResponse =
                negotiateThroughStartResponse(
                    gateway,
                    handle,
                    controller,
                    negotiatedCapabilityBits = 0L,
                    reportVideoReady = false,
                )

            assertEquals(0, audioConsumer.startCalls.get())
            assertEquals(0, handle.readyRequests.get())
            controller.onVideoConfigurationReady(startResponse.video)

            assertEquals(1, handle.readyRequests.get())
            assertEquals(DirectDisplayStreamState.CONFIRMING_SESSION, controller.model.state)
            assertEquals(0, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies rejected and throwing Audio starts fail before Video or SESSION_READY can begin.
     */
    @Test
    fun audioStartFailuresCloseBeforeVideoOrSessionReady() {
        val startResults =
            listOf(
                DirectDisplayAudioStartResult.PLAYBACK_FAILED,
                DirectDisplayAudioStartResult.CLOSED,
            )
        for (startResult in startResults) {
            val handle = FakeHandle()
            val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
            val videoConsumer = FakeVideoConsumer()
            val audioConsumer = FakeAudioConsumer(startResult = startResult)
            val controller =
                controller(
                    gateway,
                    videoConsumer = videoConsumer,
                    audioConsumer = audioConsumer,
                )
            try {
                negotiateThroughStartResponse(
                    gateway,
                    handle,
                    controller,
                    StreamingAdmissionResponse.CAPABILITY_AUDIO_DATAGRAM,
                )

                assertEquals(1, audioConsumer.startCalls.get())
                assertEquals(0, videoConsumer.configureCalls.get())
                assertEquals(0, handle.readyRequests.get())
                assertEquals(DirectDisplayStreamState.FAILED, controller.model.state)
                assertEquals(
                    DirectDisplayStreamFailure.AUDIO_PLAYBACK_FAILED,
                    controller.model.failure,
                )
                assertEquals(1, handle.closeCalls.get())
            } finally {
                controller.close()
            }
        }

        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val videoConsumer = FakeVideoConsumer()
        val audioConsumer = FakeAudioConsumer()
        audioConsumer.startFailure = IllegalStateException("start failed")
        val controller =
            controller(
                gateway,
                videoConsumer = videoConsumer,
                audioConsumer = audioConsumer,
            )
        try {
            negotiateThroughStartResponse(
                gateway,
                handle,
                controller,
                StreamingAdmissionResponse.CAPABILITY_AUDIO_DATAGRAM,
            )

            assertEquals(1, audioConsumer.startCalls.get())
            assertEquals(0, videoConsumer.configureCalls.get())
            assertEquals(0, handle.readyRequests.get())
            assertEquals(DirectDisplayStreamState.FAILED, controller.model.state)
            assertEquals(
                DirectDisplayStreamFailure.AUDIO_PLAYBACK_FAILED,
                controller.model.failure,
            )
            assertEquals(1, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies a terminal Audio callback closes an admitted negotiated session exactly once.
     */
    @Test
    fun terminalAudioFailureClosesNegotiatedSession() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val audioConsumer = FakeAudioConsumer()
        val controller = controller(gateway, audioConsumer = audioConsumer)
        try {
            negotiateAudioThroughSessionReady(gateway, handle, controller)

            controller.onAudioPlaybackFailure()

            assertEquals(DirectDisplayStreamState.FAILED, controller.model.state)
            assertEquals(
                DirectDisplayStreamFailure.AUDIO_PLAYBACK_FAILED,
                controller.model.failure,
            )
            assertEquals(1, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies PCM ownership can transfer only after successful SESSION_READY admission.
     */
    @Test
    fun audioPcmIsAcceptedOnlyAfterSessionReadySuccess() {
        val earlyHandle = FakeHandle()
        val earlyGateway = FakeGateway(StreamingSessionStartResult.Started(earlyHandle))
        val earlyAudioConsumer = FakeAudioConsumer()
        val earlyController = controller(earlyGateway, audioConsumer = earlyAudioConsumer)
        try {
            negotiateThroughStartResponse(
                earlyGateway,
                earlyHandle,
                earlyController,
                StreamingAdmissionResponse.CAPABILITY_AUDIO_DATAGRAM,
            )
            earlyController.onAudioPlaybackReady()
            assertEquals(DirectDisplayStreamState.CONFIRMING_SESSION, earlyController.model.state)

            earlyGateway.emitAudioPcmBlock(audioPcm(1))

            assertEquals(0, earlyAudioConsumer.submitCalls.get())
            assertEquals(DirectDisplayStreamState.FAILED, earlyController.model.state)
            assertEquals(DirectDisplayStreamFailure.PROTOCOL_FAILED, earlyController.model.failure)
            assertEquals(1, earlyHandle.closeCalls.get())
        } finally {
            earlyController.close()
        }

        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val audioConsumer = FakeAudioConsumer()
        val controller = controller(gateway, audioConsumer = audioConsumer)
        try {
            negotiateAudioThroughSessionReady(gateway, handle, controller)
            val expectedPcm = audioPcm(2)
            val pcm = expectedPcm.clone()

            gateway.emitAudioPcmBlock(pcm, firstPcmSampleIndex = 960L)

            assertEquals(1, audioConsumer.submitCalls.get())
            assertTrue(audioConsumer.submittedPcmReference === pcm)
            assertArrayEquals(expectedPcm, audioConsumer.submittedPcm)
            assertEquals(960L, audioConsumer.submittedFirstPcmSampleIndex)
            assertArrayEquals(ShortArray(pcm.size), pcm)
            assertEquals(DirectDisplayStreamState.WAITING_FOR_VIDEO, controller.model.state)
            assertEquals(0, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies a bounded Audio reanchor remains a successful non-terminal admission.
     */
    @Test
    fun audioReanchorSubmissionRemainsNonTerminal() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val audioConsumer =
            FakeAudioConsumer(
                submitResult = DirectDisplayAudioSubmitResult.ACCEPTED_AFTER_REANCHOR,
            )
        val controller = controller(gateway, audioConsumer = audioConsumer)
        try {
            negotiateAudioThroughSessionReady(gateway, handle, controller)

            gateway.emitAudioPcmBlock(audioPcm(3))

            assertEquals(1, audioConsumer.submitCalls.get())
            assertEquals(DirectDisplayStreamState.WAITING_FOR_VIDEO, controller.model.state)
            assertNull(controller.model.failure)
            assertEquals(0, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies every terminal Audio submission maps to its stable public failure category.
     */
    @Test
    fun audioSubmissionFailuresMapToStableCategories() {
        val failures =
            listOf(
                DirectDisplayAudioSubmitResult.PLAYBACK_FAILED to
                    DirectDisplayStreamFailure.AUDIO_PLAYBACK_FAILED,
                DirectDisplayAudioSubmitResult.NOT_STARTED to
                    DirectDisplayStreamFailure.AUDIO_PIPELINE_FAILED,
                DirectDisplayAudioSubmitResult.INVALID_BLOCK to
                    DirectDisplayStreamFailure.AUDIO_PIPELINE_FAILED,
                DirectDisplayAudioSubmitResult.CLOSED to
                    DirectDisplayStreamFailure.AUDIO_PIPELINE_FAILED,
            )
        for ((submitResult, expectedFailure) in failures) {
            val handle = FakeHandle()
            val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
            val audioConsumer = FakeAudioConsumer(submitResult = submitResult)
            val controller = controller(gateway, audioConsumer = audioConsumer)
            try {
                negotiateAudioThroughSessionReady(gateway, handle, controller)

                gateway.emitAudioPcmBlock(audioPcm(4))

                assertEquals(1, audioConsumer.submitCalls.get())
                assertEquals(DirectDisplayStreamState.FAILED, controller.model.state)
                assertEquals(expectedFailure, controller.model.failure)
                assertEquals(1, handle.closeCalls.get())
            } finally {
                controller.close()
            }
        }

        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val audioConsumer = FakeAudioConsumer()
        audioConsumer.submitFailure = IllegalStateException("submit failed")
        val controller = controller(gateway, audioConsumer = audioConsumer)
        try {
            negotiateAudioThroughSessionReady(gateway, handle, controller)
            val pcm = audioPcm(5)

            gateway.emitAudioPcmBlock(pcm)

            assertEquals(1, audioConsumer.submitCalls.get())
            assertArrayEquals(ShortArray(pcm.size), pcm)
            assertEquals(DirectDisplayStreamState.FAILED, controller.model.state)
            assertEquals(
                DirectDisplayStreamFailure.AUDIO_PLAYBACK_FAILED,
                controller.model.failure,
            )
            assertEquals(1, handle.closeCalls.get())
        } finally {
            controller.close()
        }
    }

    /**
     * Verifies old Audio callbacks and events cannot cross a stopped attempt boundary.
     */
    @Test
    fun staleAudioCallbacksAndEventsCannotCrossStop() {
        val handle = FakeHandle()
        val gateway = FakeGateway(StreamingSessionStartResult.Started(handle))
        val audioConsumer = FakeAudioConsumer()
        val controller = controller(gateway, audioConsumer = audioConsumer)
        try {
            negotiateThroughStartResponse(
                gateway,
                handle,
                controller,
                StreamingAdmissionResponse.CAPABILITY_AUDIO_DATAGRAM,
            )

            controller.stop()
            controller.onAudioPlaybackReady()
            controller.onAudioPlaybackFailure()
            gateway.emitAudioPcmBlock(audioPcm(6))

            assertEquals(DirectDisplayStreamState.STOPPED, controller.model.state)
            assertNull(controller.model.failure)
            assertEquals(0, audioConsumer.submitCalls.get())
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
     * @param negotiatedCapabilityBits Exact mutual capabilities reported with READY.
     * @param reportVideoReady Whether to complete the Video readiness barrier automatically.
     * @return Exact successful Host proposal.
     */
    private fun negotiateThroughStartResponse(
        gateway: FakeGateway,
        handle: FakeHandle,
        controller: DirectDisplayStreamController,
        negotiatedCapabilityBits: Long = 0L,
        reportVideoReady: Boolean = true,
    ): StartSessionResponse {
        controller.start()
        gateway.emitState(
            StreamingSessionState.READY,
            negotiatedCapabilityBits = negotiatedCapabilityBits,
        )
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
        if (reportVideoReady &&
            controller.model.state == DirectDisplayStreamState.INITIALIZING_MEDIA
        ) {
            controller.onVideoConfigurationReady(startResponse.video)
        }
        return startResponse
    }

    /**
     * Advance one Audio-capable controller through successful SESSION_READY.
     *
     * @param gateway Fake event source.
     * @param handle Recording handle.
     * @param controller Controller under test.
     * @return Exact successful Host proposal.
     */
    private fun negotiateAudioThroughSessionReady(
        gateway: FakeGateway,
        handle: FakeHandle,
        controller: DirectDisplayStreamController,
    ): StartSessionResponse {
        val response =
            negotiateThroughStartResponse(
                gateway,
                handle,
                controller,
                StreamingAdmissionResponse.CAPABILITY_AUDIO_DATAGRAM,
            )
        controller.onAudioPlaybackReady()
        gateway.emitReadySucceeded(handle.readyCorrelation)
        return response
    }

    /**
     * Prepare one fresh explicit successor through the point where commit is submitted.
     *
     * @param gateway Fake event source.
     * @param handle Recording handle.
     * @param controller Already-streaming controller.
     * @param replacementDisplayId Fresh opaque Display ID.
     * @return Exact prepared Host transaction.
     */
    private fun prepareReplacementSuccessor(
        gateway: FakeGateway,
        handle: FakeHandle,
        controller: DirectDisplayStreamController,
        replacementDisplayId: ByteArray,
    ): PrepareSessionReplacementResponse {
        assertTrue(controller.loadReplacementScreens())
        gateway.emitCatalog(
            DisplayCatalogSnapshot(
                handle.displayCorrelation,
                CATALOG_REVISION + 1,
                listOf(display(replacementDisplayId, "Replacement", primary = false)),
            ),
        )
        assertTrue(controller.replaceScreen(replacementDisplayId))
        val request = requireNotNull(handle.replacementStartRequest)
        val successor =
            response(
                handle.replacementPrepareCorrelation,
                sessionSeed = replacementDisplayId[0].toInt() + 20,
                sessionWireId = replacementDisplayId[0].toLong() + 20,
                codecConfigurationGeneration = 2,
            )
        val preparation =
            PrepareSessionReplacementResponse(
                handle.replacementPrepareCorrelation,
                ByteArray(16).also { it[0] = (replacementDisplayId[0] + 40).toByte() },
                successor,
                15_000,
            )
        gateway.emitReplacementPrepared(request, preparation)
        return preparation
    }

    /**
     * Build one exact fixed-profile PCM block.
     *
     * @param value Sample value repeated through the block.
     * @return Independently owned interleaved stereo PCM values.
     */
    private fun audioPcm(value: Int): ShortArray = ShortArray(DirectDisplayAudioProfile.SAMPLES_PER_BLOCK) { value.toShort() }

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
        audioConsumer: DirectDisplayAudioSink = FakeAudioConsumer(),
        timeoutScheduler: DirectDisplayStreamTimeoutScheduler = FakeTimeoutScheduler(),
        videoPreferences: DirectDisplayVideoPreferences = VIDEO_PREFERENCES,
        target: DirectDisplayLaunchTarget = DirectDisplayLaunchTarget(HOST_ID_TEXT, DISPLAY_ID, CATALOG_REVISION),
        onDisplayPresented: (DirectDisplayLaunchTarget) -> Unit = {},
    ): DirectDisplayStreamController =
        DirectDisplayStreamController(
            gateway,
            target,
            videoPreferences,
            videoConsumer,
            audioConsumer,
            timeoutScheduler,
            onDisplayPresented = onDisplayPresented,
            onModelChanged = models::add,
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
         * @param negotiatedCapabilityBits Exact Client/Host capability intersection for READY.
         */
        fun emitState(
            state: StreamingSessionState,
            failure: StreamingConnectionFailure? = null,
            negotiatedCapabilityBits: Long = 0L,
        ) {
            listener?.onEvent(
                StreamingSessionEvent.StateChanged(
                    StreamingSessionSnapshot(
                        HOST_ID_TEXT,
                        state,
                        if (state == StreamingSessionState.READY) GENERATION else null,
                        if (state == StreamingSessionState.READY) {
                            StreamingAdmissionResponse(
                                negotiatedCapabilityBits,
                                HOST_ID,
                                65_536,
                                16_777_216,
                            )
                        } else {
                            null
                        },
                        failure,
                        if (state == StreamingSessionState.READY) {
                            StreamingRouteCoordinates("winner.example", 48000)
                        } else {
                            null
                        },
                        if (state == StreamingSessionState.READY) {
                            negotiatedCapabilityBits
                        } else {
                            0L
                        },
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

        /** Emit successful dormant successor preparation. */
        fun emitReplacementPrepared(
            request: StartSessionRequest,
            response: PrepareSessionReplacementResponse,
        ) {
            listener?.onEvent(
                StreamingSessionEvent.SessionReplacementPrepared(
                    HOST_ID_TEXT,
                    GENERATION,
                    request,
                    response,
                ),
            )
        }

        /** Emit successful irreversible successor commit. */
        fun emitReplacementCommitted(
            predecessor: StartSessionResponse,
            preparation: PrepareSessionReplacementResponse,
            request: SessionReadyRequest,
            correlationId: Long,
            directInputReady: Boolean = false,
        ) {
            listener?.onEvent(
                StreamingSessionEvent.SessionReplacementCommitted(
                    HOST_ID_TEXT,
                    GENERATION,
                    predecessor,
                    preparation,
                    request,
                    correlationId,
                    directInputReady,
                ),
            )
        }

        /** Emit successful predecessor-preserving replacement cancellation. */
        fun emitReplacementCancelled(
            preparation: PrepareSessionReplacementResponse,
            correlationId: Long,
        ) {
            listener?.onEvent(
                StreamingSessionEvent.SessionReplacementCancelled(
                    HOST_ID_TEXT,
                    GENERATION,
                    preparation,
                    correlationId,
                ),
            )
        }

        /** Emit one Host commit rejection for the current prepared successor. */
        fun emitReplacementCommitFailed(
            preparation: PrepareSessionReplacementResponse,
            request: SessionReadyRequest,
            correlationId: Long,
            status: ProtocolV1FailureStatus,
        ) {
            listener?.onEvent(
                StreamingSessionEvent.SessionReplacementCommitRequestFailed(
                    HOST_ID_TEXT,
                    GENERATION,
                    preparation,
                    request,
                    correlationId,
                    status,
                ),
            )
        }

        /** Emit one actor-owned local replacement submission failure. */
        fun emitReplacementFailedLocally(
            stage: SessionReplacementStage,
            request: StartSessionRequest,
            correlationId: Long,
            reason: SessionReplacementLocalFailureReason,
        ) {
            listener?.onEvent(
                StreamingSessionEvent.SessionReplacementFailedLocally(
                    HOST_ID_TEXT,
                    GENERATION,
                    stage,
                    request,
                    correlationId,
                    reason,
                ),
            )
        }

        /** Emit actor-owned expiry of one still-prepared dormant successor. */
        fun emitReplacementExpired(
            request: StartSessionRequest,
            preparation: PrepareSessionReplacementResponse,
        ) {
            listener?.onEvent(
                StreamingSessionEvent.SessionReplacementExpired(
                    HOST_ID_TEXT,
                    GENERATION,
                    request,
                    preparation,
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

        /**
         * Emit one complete current-generation decoded Audio block.
         *
         * @param interleavedPcm Exact independently owned interleaved PCM16 values.
         * @param firstPcmSampleIndex First per-channel sample represented by this block.
         * @param recoveredPacketCount Number of packets reconstructed from parity.
         * @param concealedPacketCount Number of intervals decoded with Opus PLC.
         * @param generation Transport generation carried by the event.
         */
        fun emitAudioPcmBlock(
            interleavedPcm: ShortArray,
            firstPcmSampleIndex: Long = 0L,
            recoveredPacketCount: Int = 0,
            concealedPacketCount: Int = 0,
            generation: Long = GENERATION,
        ) {
            listener?.onEvent(
                StreamingSessionEvent.AudioPcmBlock(
                    HOST_ID_TEXT,
                    generation,
                    interleavedPcm,
                    firstPcmSampleIndex,
                    recoveredPacketCount,
                    concealedPacketCount,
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
                null,
            )
        val displayCorrelation = 41L
        val startCorrelation = 42L
        val readyCorrelation = 43L
        val replacementPrepareCorrelation = 45L
        val replacementCommitCorrelation = 46L
        val replacementCancelCorrelation = 47L
        val displayRequests = AtomicInteger()
        val startRequests = AtomicInteger()
        val readyRequests = AtomicInteger()
        val requestIdrCalls = AtomicInteger()
        val requestFreshIdrCalls = AtomicInteger()
        val confirmVideoRecoveryCalls = AtomicInteger()
        val replacementPrepareCalls = AtomicInteger()
        val replacementCommitCalls = AtomicInteger()
        val replacementCancelCalls = AtomicInteger()
        val keyUpdates = ArrayList<DirectDisplayKeyUpdate>()
        val scrollUpdates = ArrayList<DirectDisplayPointerUpdate>()
        val touchUpdates = ArrayList<DirectDisplayTouchUpdate>()
        val closeCalls = AtomicInteger()
        var startRequest: StartSessionRequest? = null
        var readyRequest: SessionReadyRequest? = null
        var replacementStartRequest: StartSessionRequest? = null
        var replacementReadyRequest: SessionReadyRequest? = null
        var onDisplayRequest: (() -> Unit)? = null
        var onStartRequest: ((StartSessionRequest) -> Unit)? = null
        var onReadyRequest: (() -> Unit)? = null
        var onReplacementCommitRequest: (() -> Unit)? = null
        var onReplacementCancelRequest: (() -> Unit)? = null
        var requestIdrCorrelation: Long? = 44L
        var requestFreshIdrFailure: RuntimeException? = null
        var confirmedRecoveryFrameId = 0L
        var touchSubmitResult = DirectDisplayInputSubmitResult.ACCEPTED
        var keySubmitResult = DirectDisplayInputSubmitResult.ACCEPTED
        var scrollSubmitResult = DirectDisplayInputSubmitResult.ACCEPTED

        override fun sendGetHostInfoRequest(): Long? = null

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

        override fun prepareSessionReplacement(successor: StartSessionRequest): Long? {
            replacementPrepareCalls.incrementAndGet()
            replacementStartRequest = successor
            return replacementPrepareCorrelation
        }

        override fun commitSessionReplacement(successor: SessionReadyRequest): Long? {
            replacementCommitCalls.incrementAndGet()
            replacementReadyRequest = successor
            onReplacementCommitRequest?.invoke()
            return replacementCommitCorrelation
        }

        override fun cancelSessionReplacement(): Long? {
            replacementCancelCalls.incrementAndGet()
            onReplacementCancelRequest?.invoke()
            return replacementCancelCorrelation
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

        override fun sendDirectDisplayKey(update: DirectDisplayKeyUpdate): DirectDisplayInputSubmitResult {
            keyUpdates.add(update)
            return keySubmitResult
        }

        override fun sendDirectDisplayPointer(update: DirectDisplayPointerUpdate): DirectDisplayInputSubmitResult {
            scrollUpdates.add(update)
            return scrollSubmitResult
        }

        override fun sendDirectDisplayTouch(update: DirectDisplayTouchUpdate): DirectDisplayInputSubmitResult {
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
     * Recording Audio playback boundary with explicit lifecycle and submission dispositions.
     *
     * @param startResult Result returned for every playback start.
     * @param submitResult Result returned for every PCM submission.
     * @param operations Optional ordering trace shared with the other media boundaries.
     */
    private class FakeAudioConsumer(
        private val startResult: DirectDisplayAudioStartResult =
            DirectDisplayAudioStartResult.STARTED,
        private val submitResult: DirectDisplayAudioSubmitResult =
            DirectDisplayAudioSubmitResult.ACCEPTED,
        private val operations: MutableList<String>? = null,
    ) : DirectDisplayAudioSink {
        val startCalls = AtomicInteger()
        val submitCalls = AtomicInteger()
        val closeCalls = AtomicInteger()
        val replacementResetCalls = AtomicInteger()
        var onStart: (() -> Unit)? = null
        var startFailure: RuntimeException? = null
        var submitFailure: RuntimeException? = null
        var submittedPcm = ShortArray(0)
        var submittedPcmReference: ShortArray? = null
        var submittedFirstPcmSampleIndex = -1L

        override fun start(): DirectDisplayAudioStartResult {
            operations?.add("audio-start")
            startCalls.incrementAndGet()
            startFailure?.let { throw it }
            onStart?.invoke()
            return startResult
        }

        override fun submitPcmBlock(
            pcm: ShortArray,
            firstPcmSampleIndex: Long,
        ): DirectDisplayAudioSubmitResult {
            operations?.add("audio-submit")
            submitCalls.incrementAndGet()
            submittedPcm = pcm.clone()
            submittedPcmReference = pcm
            submittedFirstPcmSampleIndex = firstPcmSampleIndex
            submitFailure?.let { throw it }
            pcm.fill(0)
            return submitResult
        }

        override fun resetForSessionReplacement(): DirectDisplayAudioReplacementResult =
            DirectDisplayAudioReplacementResult.RESET.also {
                replacementResetCalls.incrementAndGet()
            }

        override val isShutdownComplete: Boolean
            get() = false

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
        var submitResult: DirectDisplayVideoSubmitResult =
            DirectDisplayVideoSubmitResult.ACCEPTED,
        private val operations: MutableList<String>? = null,
        override val maximumAccessUnitBytes: Int =
            DirectDisplayVideoDecoderLimits.DEFAULT_MAXIMUM_ACCESS_UNIT_BYTES,
    ) : DirectDisplayVideoConsumer {
        val configureCalls = AtomicInteger()
        val submitCalls = AtomicInteger()
        val replacementPrepareCalls = AtomicInteger()
        val replacementCommitCalls = AtomicInteger()
        val replacementCancelCalls = AtomicInteger()
        var replacementPrepareResult =
            DirectDisplayVideoReplacementPrepareResult.PREPARED
        var replacementCommitResult =
            DirectDisplayVideoReplacementCommitResult.COMMITTED
        var configuredVideo: AcceptedVideoConfiguration? = null
        var submittedAccessUnit = ByteArray(0)
        var submittedFrameId = 0L
        var submittedKeyFrame = false
        var submittedCodecConfigurationGeneration = 0L
        var onConfigure: ((AcceptedVideoConfiguration) -> Unit)? = null

        override fun configure(configuration: AcceptedVideoConfiguration): DirectDisplayVideoConfigureResult {
            operations?.add("configure")
            configureCalls.incrementAndGet()
            configuredVideo = configuration
            onConfigure?.invoke(configuration)
            return configureResult
        }

        override fun prepareReplacement(configuration: AcceptedVideoConfiguration): DirectDisplayVideoReplacementPrepareResult {
            replacementPrepareCalls.incrementAndGet()
            configuredVideo = configuration
            return replacementPrepareResult
        }

        override fun commitReplacement(): DirectDisplayVideoReplacementCommitResult {
            replacementCommitCalls.incrementAndGet()
            return replacementCommitResult
        }

        override fun cancelReplacement(): Boolean {
            replacementCancelCalls.incrementAndGet()
            return true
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
        fun response(
            correlationId: Long,
            sessionSeed: Int = 8,
            sessionWireId: Long = 3,
            mediaEpoch: Long = 1,
            codecConfigurationGeneration: Long = 1,
            width: Int = 1920,
            height: Int = 1080,
        ): StartSessionResponse =
            StartSessionResponse(
                correlationId,
                ByteArray(16).also { it[0] = sessionSeed.toByte() },
                sessionWireId,
                mediaEpoch,
                1_200,
                1_024,
                AcceptedVideoConfiguration(
                    QuicVideoCodec.H264,
                    100,
                    8,
                    QuicVideoChroma.YUV420,
                    QuicVideoDynamicRange.SDR,
                    width,
                    height,
                    60,
                    1,
                    20_000,
                    0,
                    codecConfigurationGeneration,
                    0,
                    0,
                ),
            )
    }
}
