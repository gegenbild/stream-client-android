package com.limelight.nvstream.quic

import com.limelight.BuildConfig
import com.limelight.nvstream.quic.input.DirectDisplayInputSubmitResult
import com.limelight.nvstream.quic.input.DirectDisplayKeyUpdate
import com.limelight.nvstream.quic.input.DirectDisplayPointerUpdate
import com.limelight.nvstream.quic.input.DirectDisplayTouchUpdate
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.util.Base64
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Exercises process-level invitation, actor, observer, and terminal-result ownership.
 */
class QuicSecurityRuntimeTest {
    /**
     * Verifies opening an invitation retains only review state and performs no actor/network work.
     */
    @Test
    fun openInvitationIsBoundedAndDoesNotConstructActor() {
        val factory = FakeActorFactory()
        val runtime = QuicSecurityRuntime.forTest(factory, maximumSessions = 1)
        try {
            val snapshot = runtime.openInvitation(invitationUri("sunshine.local"))

            assertEquals(PairingSessionPhase.REVIEW, snapshot.phase)
            assertEquals("sunshine.local", snapshot.route)
            assertEquals(PairingRouteSource.INVITATION_HINT, snapshot.routeSource)
            assertEquals(HOST_UUID, snapshot.hostId)
            assertEquals("41:42:43:44:45:46:47:48", snapshot.hostIdentityFingerprint)
            assertEquals(47989, snapshot.port)
            assertTrue(factory.actors.isEmpty())
            assertThrows(IllegalStateException::class.java) {
                runtime.openInvitation(invitationUri(null))
            }

            assertTrue(runtime.cancel(snapshot.sessionId))
            assertNull(runtime.getSnapshot(snapshot.sessionId))
            val replacement = runtime.openInvitation(invitationUri(null))
            assertNotEquals(snapshot.sessionId, replacement.sessionId)
            assertNull(replacement.route)
            assertNull(replacement.routeSource)
        } finally {
            runtime.close()
        }
    }

    /**
     * Verifies explicit routing wins, manual routing is validated, and confirmation starts once.
     */
    @Test
    fun confirmationTransfersInvitationAndStartsExactlyOnce() {
        val factory = FakeActorFactory()
        val runtime = QuicSecurityRuntime.forTest(factory)
        try {
            val explicit =
                runtime.openInvitation(
                    invitationUri("hint.local"),
                    explicitRoute = "[2001:DB8::5]",
                )
            assertEquals("2001:db8::5", explicit.route)
            assertEquals(PairingRouteSource.EXPLICIT, explicit.routeSource)

            val updates = ArrayList<PairingSessionUpdate>()
            runtime.subscribe(explicit.sessionId) { updates.add(it) }
            assertEquals(
                PairingSessionStartResult.STARTED,
                runtime.confirm(
                    explicit.sessionId,
                    "ignored.local",
                    "Artemis".toByteArray(StandardCharsets.UTF_8),
                ),
            )

            val actor = factory.actors.single()
            assertEquals("2001:db8::5", actor.route)
            assertEquals("Artemis", actor.clientName)
            assertTrue(actor.started.get())
            assertEquals(
                PairingSessionPhase.CONNECTING,
                runtime.getSnapshot(explicit.sessionId)?.phase,
            )
            assertEquals(
                PairingSessionStartResult.ALREADY_STARTED,
                runtime.confirm(
                    explicit.sessionId,
                    null,
                    "Artemis".toByteArray(StandardCharsets.UTF_8),
                ),
            )
            assertEquals(1, factory.actors.size)
            assertTrue(
                updates.filterIsInstance<PairingSessionUpdate.Active>().any {
                    it.snapshot.phase == PairingSessionPhase.CONNECTING
                },
            )
        } finally {
            runtime.close()
        }
    }

    /**
     * Verifies absent route input fails before actor creation and valid manual IPv6 is retained.
     */
    @Test
    fun manualRouteIsRequiredAndVisibleAfterConfirmation() {
        val factory = FakeActorFactory()
        val runtime = QuicSecurityRuntime.forTest(factory)
        try {
            val snapshot = runtime.openInvitation(invitationUri(null))
            assertThrows(IllegalArgumentException::class.java) {
                runtime.confirm(
                    snapshot.sessionId,
                    null,
                    "Artemis".toByteArray(StandardCharsets.UTF_8),
                )
            }
            assertThrows(IllegalArgumentException::class.java) {
                runtime.confirm(
                    snapshot.sessionId,
                    "bad route",
                    "Artemis".toByteArray(StandardCharsets.UTF_8),
                )
            }
            assertTrue(factory.actors.isEmpty())

            assertEquals(
                PairingSessionStartResult.STARTED,
                runtime.confirm(
                    snapshot.sessionId,
                    "[::1]",
                    "Artemis".toByteArray(StandardCharsets.UTF_8),
                ),
            )
            val connecting = requireNotNull(runtime.getSnapshot(snapshot.sessionId))
            assertEquals("::1", connecting.route)
            assertEquals(PairingRouteSource.MANUAL, connecting.routeSource)
            assertEquals("::1", factory.actors.single().route)
        } finally {
            runtime.close()
        }
    }

    /**
     * Verifies terminal actor events remove the actor/session before main-executor publication,
     * retain only sanitized UI state, and support Activity re-subscription.
     */
    @Test
    fun terminalResultRemovesSessionAndCanBeResubscribed() {
        val callbacks = ArrayDeque<Runnable>()
        val factory = FakeActorFactory()
        val runtime =
            QuicSecurityRuntime.forTest(
                factory,
                callbackExecutor = Executor { callbacks.addLast(it) },
            )
        try {
            val snapshot = runtime.openInvitation(invitationUri("host.local"))
            val updates = ArrayList<PairingSessionUpdate>()
            runtime.subscribe(snapshot.sessionId) { updates.add(it) }
            drain(callbacks)
            runtime.confirm(
                snapshot.sessionId,
                null,
                "Artemis".toByteArray(StandardCharsets.UTF_8),
            )
            drain(callbacks)

            factory.actors.single().succeed()
            assertNull(runtime.getSnapshot(snapshot.sessionId))
            assertTrue(updates.none { it is PairingSessionUpdate.Succeeded })
            drain(callbacks)
            assertTrue(updates.last() is PairingSessionUpdate.Succeeded)

            val restored = ArrayList<PairingSessionUpdate>()
            runtime.subscribe(snapshot.sessionId) { restored.add(it) }
            drain(callbacks)
            assertTrue(restored.single() is PairingSessionUpdate.Succeeded)
            assertTrue(runtime.dismissResult(snapshot.sessionId))

            val missing = ArrayList<PairingSessionUpdate>()
            runtime.subscribe(snapshot.sessionId) { missing.add(it) }
            drain(callbacks)
            assertEquals(PairingSessionUpdate.Missing, missing.single())
        } finally {
            runtime.close()
        }
    }

    /**
     * Verifies actor failure discards exception details and cancellation destroys actor ownership.
     */
    @Test
    fun failureAndCancellationCleanEveryRuntimeOwner() {
        val factory = FakeActorFactory()
        val runtime = QuicSecurityRuntime.forTest(factory)
        try {
            val failed = runtime.openInvitation(invitationUri("host.local"))
            val failedUpdates = ArrayList<PairingSessionUpdate>()
            runtime.subscribe(failed.sessionId) { failedUpdates.add(it) }
            runtime.confirm(
                failed.sessionId,
                null,
                "Artemis".toByteArray(StandardCharsets.UTF_8),
            )
            factory.actors.single().fail()

            assertNull(runtime.getSnapshot(failed.sessionId))
            val failure = failedUpdates.last() as PairingSessionUpdate.Failed
            assertEquals(PairingConnectionFailure.HANDSHAKE_FAILED, failure.reason)

            val cancelled = runtime.openInvitation(invitationUri("other.local"))
            runtime.confirm(
                cancelled.sessionId,
                null,
                "Artemis".toByteArray(StandardCharsets.UTF_8),
            )
            val actor = factory.actors.last()
            assertTrue(runtime.cancel(cancelled.sessionId))
            assertTrue(actor.closed.get())
            assertThrows(IllegalStateException::class.java) {
                actor.invitation.copyInvitationSecret()
            }
            assertFalse(runtime.cancel(cancelled.sessionId))
        } finally {
            runtime.close()
        }
    }

    /**
     * Verifies actor construction/start failures become sanitized terminal results and free budget.
     */
    @Test
    fun constructionAndStartRejectionFailClosed() {
        val constructorFailureFactory = FakeActorFactory(failConstruction = true)
        val constructorRuntime =
            QuicSecurityRuntime.forTest(constructorFailureFactory, maximumSessions = 1)
        try {
            val snapshot = constructorRuntime.openInvitation(invitationUri("host.local"))
            val updates = ArrayList<PairingSessionUpdate>()
            constructorRuntime.subscribe(snapshot.sessionId) { updates.add(it) }

            assertEquals(
                PairingSessionStartResult.FAILED_TO_START,
                constructorRuntime.confirm(
                    snapshot.sessionId,
                    null,
                    "Artemis".toByteArray(StandardCharsets.UTF_8),
                ),
            )
            assertNull(constructorRuntime.getSnapshot(snapshot.sessionId))
            assertEquals(
                PairingConnectionFailure.START_FAILED,
                (updates.last() as PairingSessionUpdate.Failed).reason,
            )
            constructorRuntime.openInvitation(invitationUri("replacement.local"))
        } finally {
            constructorRuntime.close()
        }

        val rejectionFactory = FakeActorFactory(startResult = false)
        val rejectionRuntime = QuicSecurityRuntime.forTest(rejectionFactory)
        try {
            val snapshot = rejectionRuntime.openInvitation(invitationUri("host.local"))
            val updates = ArrayList<PairingSessionUpdate>()
            rejectionRuntime.subscribe(snapshot.sessionId) { updates.add(it) }
            assertEquals(
                PairingSessionStartResult.FAILED_TO_START,
                rejectionRuntime.confirm(
                    snapshot.sessionId,
                    null,
                    "Artemis".toByteArray(StandardCharsets.UTF_8),
                ),
            )
            assertTrue(
                rejectionFactory.actors
                    .single()
                    .closed
                    .get(),
            )
            assertEquals(
                PairingConnectionFailure.START_FAILED,
                (updates.last() as PairingSessionUpdate.Failed).reason,
            )
        } finally {
            rejectionRuntime.close()
        }
    }

    /**
     * Verifies observer retention is bounded independently from the session and proof bounds.
     */
    @Test
    fun observersAreBoundedAndSubscriptionsAreIdempotent() {
        val runtime = QuicSecurityRuntime.forTest(FakeActorFactory())
        try {
            val snapshot = runtime.openInvitation(invitationUri("host.local"))
            val subscriptions =
                List(8) {
                    runtime.subscribe(snapshot.sessionId) {
                        // Initial state delivery is sufficient for this retention-bound test.
                    }
                }
            assertThrows(IllegalStateException::class.java) {
                runtime.subscribe(snapshot.sessionId) {
                    // This callback must never be retained.
                }
            }

            subscriptions.first().close()
            subscriptions.first().close()
            val replacement =
                runtime.subscribe(snapshot.sessionId) {
                    // Closing one observer must free exactly one slot.
                }
            replacement.close()
            subscriptions.drop(1).forEach { it.close() }
        } finally {
            runtime.close()
        }
    }

    /**
     * Verifies closing a subscription suppresses callbacks already submitted to the executor.
     */
    @Test
    fun closedSubscriptionSuppressesQueuedCallbacks() {
        val callbacks = ArrayDeque<Runnable>()
        val runtime =
            QuicSecurityRuntime.forTest(
                FakeActorFactory(),
                callbackExecutor = Executor { callbacks.addLast(it) },
            )
        try {
            val snapshot = runtime.openInvitation(invitationUri("host.local"))
            val updates = ArrayList<PairingSessionUpdate>()
            val subscription =
                runtime.subscribe(snapshot.sessionId) {
                    updates.add(it)
                }

            subscription.close()
            drain(callbacks)
            assertTrue(updates.isEmpty())
            assertTrue(runtime.cancel(snapshot.sessionId))
            drain(callbacks)
            assertTrue(updates.isEmpty())
        } finally {
            runtime.close()
        }
    }

    /**
     * Verifies explicit routes win, invitation hints and stored routes are manually overridable,
     * and the public directory boundary remains bounded, deterministic, and defensively copied.
     */
    @Test
    fun explicitRouteWinsWithOverridableHintAndPairedFallback() {
        val laterHostId = HOST_ID.clone().also { it[0] = 2 }
        val pairedEndpoint = PairedHostEndpoint(HOST_ID, "PAIRED.EXAMPLE", 48000)
        val directory =
            FakeEndpointDirectory(
                listOf(
                    PairedHostEndpoint(laterHostId, "later.example", 48001),
                    pairedEndpoint,
                ),
            )
        val factory = FakeActorFactory()
        val runtime =
            QuicSecurityRuntime.forTest(
                factory,
                endpointDirectory = directory,
            )
        try {
            val snapshot =
                runtime.openInvitation(
                    invitationUri("attacker-hint.example"),
                )
            assertEquals("attacker-hint.example", snapshot.route)
            assertEquals(PairingRouteSource.INVITATION_HINT, snapshot.routeSource)
            assertEquals(47989, snapshot.port)
            assertEquals(
                PairingSessionStartResult.STARTED,
                runtime.confirm(
                    snapshot.sessionId,
                    "MANUAL-HINT-OVERRIDE.EXAMPLE",
                    "Artemis".toByteArray(StandardCharsets.UTF_8),
                ),
            )
            assertEquals(
                "manual-hint-override.example",
                requireNotNull(runtime.getSnapshot(snapshot.sessionId)).route,
            )
            assertEquals(
                PairingRouteSource.MANUAL,
                runtime.getSnapshot(snapshot.sessionId)?.routeSource,
            )
            assertEquals("manual-hint-override.example", factory.actors.single().route)
            assertEquals(47989, factory.actors.single().port)
            assertTrue(factory.actors.single().authenticateExistingEndpoint)

            val explicit =
                runtime.openInvitation(
                    invitationUri("ignored-hint.example"),
                    explicitRoute = "EXPLICIT.EXAMPLE",
                )
            assertEquals("explicit.example", explicit.route)
            assertEquals(PairingRouteSource.EXPLICIT, explicit.routeSource)
            assertEquals(47989, explicit.port)
            assertEquals(
                PairingSessionStartResult.STARTED,
                runtime.confirm(
                    explicit.sessionId,
                    "ignored-explicit-override.example",
                    "Artemis".toByteArray(StandardCharsets.UTF_8),
                ),
            )
            assertEquals("explicit.example", factory.actors.last().route)
            assertEquals(47989, factory.actors.last().port)
            assertTrue(factory.actors.last().authenticateExistingEndpoint)

            val fallback = runtime.openInvitation(invitationUri(null))
            assertEquals("paired.example", fallback.route)
            assertEquals(PairingRouteSource.PAIRED_ENDPOINT, fallback.routeSource)
            assertEquals(48000, fallback.port)
            assertEquals(
                PairingSessionStartResult.STARTED,
                runtime.confirm(
                    fallback.sessionId,
                    "",
                    "Artemis".toByteArray(StandardCharsets.UTF_8),
                ),
            )
            assertEquals("paired.example", factory.actors.last().route)
            assertEquals(48000, factory.actors.last().port)
            assertFalse(factory.actors.last().authenticateExistingEndpoint)

            val manualOverride = runtime.openInvitation(invitationUri(null))
            assertEquals(
                PairingSessionStartResult.STARTED,
                runtime.confirm(
                    manualOverride.sessionId,
                    "MANUAL-REFRESH.EXAMPLE",
                    "Artemis".toByteArray(StandardCharsets.UTF_8),
                ),
            )
            val overridden = requireNotNull(runtime.getSnapshot(manualOverride.sessionId))
            assertEquals("manual-refresh.example", overridden.route)
            assertEquals(PairingRouteSource.MANUAL, overridden.routeSource)
            assertEquals(47989, overridden.port)
            assertEquals("manual-refresh.example", factory.actors.last().route)
            assertEquals(47989, factory.actors.last().port)
            assertTrue(factory.actors.last().authenticateExistingEndpoint)

            val listed = runtime.listPairedHostEndpoints(2)
            assertEquals(2, listed.size)
            assertArrayEquals(HOST_ID, listed.first().hostId)
            assertThrows(UnsupportedOperationException::class.java) {
                @Suppress("UNCHECKED_CAST")
                (listed as MutableList<PairedHostEndpoint>).add(pairedEndpoint)
            }
            val returnedId = listed.first().hostId
            returnedId[0] = 99
            assertArrayEquals(HOST_ID, listed.first().hostId)

            val loaded = requireNotNull(runtime.getPairedHostEndpoint(HOST_ID))
            assertEquals("paired.example", loaded.routeHost)
            assertEquals(48000, loaded.quicPort)
            assertNull(runtime.getPairedHostEndpoint(ByteArray(16)))
            assertThrows(IllegalArgumentException::class.java) {
                runtime.listPairedHostEndpoints(0)
            }
            assertThrows(IllegalArgumentException::class.java) {
                runtime.listPairedHostEndpoints(
                    HostSecurityStore.MAXIMUM_ENDPOINT_RESULTS + 1,
                )
            }
        } finally {
            runtime.close()
        }
        assertThrows(IllegalStateException::class.java) {
            runtime.listPairedHostEndpoints()
        }
    }

    /**
     * Verifies the paired-Host convenience API resolves a Route inside the Host reservation while
     * advertising the direct-display real-time input capability.
     */
    @Test
    fun pairedHostStreamingConvenienceApiUsesCurrentDurableEndpoint() {
        val endpoint = PairedHostEndpoint(HOST_ID, "CURRENT-ENDPOINT.EXAMPLE", 48017)
        val route =
            PairedHostRoute(
                HOST_ID,
                1,
                endpoint.routeHost,
                endpoint.quicPort,
                true,
                0,
                null,
                HostRouteSource.MANUAL,
                null,
            )
        var capturedRoute = ""
        var capturedPort = 0
        var capturedCapabilities = -1L
        var capturedSoftwareVersion = ""
        var actorClosed = false
        val streamingFactory =
            StreamingSessionActorFactory {
                routeHost,
                port,
                _,
                capabilityBits,
                softwareVersionUtf8,
                _,
                _,
                ->
                capturedRoute = routeHost
                capturedPort = port
                capturedCapabilities = capabilityBits
                capturedSoftwareVersion =
                    String(softwareVersionUtf8, StandardCharsets.UTF_8)
                object : StreamingSessionActor {
                    override fun start(): Boolean = true

                    override fun sendGetHostInfoRequest(): Long? = null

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

                    override fun closeForResourceLimit() {
                        actorClosed = true
                    }

                    override fun close() {
                        actorClosed = true
                    }
                }
            }
        val runtime =
            QuicSecurityRuntime.forTest(
                FakeActorFactory(),
                endpointDirectory = FakeEndpointDirectory(listOf(endpoint)),
                hostSecurityBindingLookup =
                    HostSecurityBindingLookup { hostId ->
                        if (hostId.contentEquals(HOST_ID)) testBinding() else null
                    },
                streamingActorFactory = streamingFactory,
                pairedHostRouteDirectory =
                    object : PairedHostRouteDirectory {
                        override fun loadRoutes(hostId: ByteArray): List<PairedHostRoute> =
                            if (hostId.contentEquals(HOST_ID)) listOf(route) else emptyList()

                        override fun recordRouteReady(
                            hostId: ByteArray,
                            routeId: Long,
                            coordinateGeneration: Long,
                            routeHost: String,
                            quicPort: Int,
                            readyAtEpochMillis: Long,
                        ) = Unit
                    },
            )
        try {
            val result = runtime.startStreamingSessionForPairedHost(HOST_ID)
            assertTrue(result is StreamingSessionStartResult.Started)
            assertEquals("current-endpoint.example", capturedRoute)
            assertEquals(48017, capturedPort)
            assertEquals(
                StreamingAdmissionResponse.CAPABILITY_REALTIME_INPUT_DATAGRAM or
                    StreamingAdmissionResponse.CAPABILITY_AUDIO_DATAGRAM or
                    StreamingAdmissionResponse.CAPABILITY_MIC_DATAGRAM or
                    StreamingAdmissionResponse.CAPABILITY_PHYSICAL_KEYBOARD or
                    StreamingAdmissionResponse.CAPABILITY_POINTER_SCROLL or
                    StreamingAdmissionResponse.CAPABILITY_POINTER_INPUT or
                    StreamingAdmissionResponse.CAPABILITY_VIDEO_RS_FEC or
                    StreamingAdmissionResponse.CAPABILITY_FRAME_SCOPED_VIDEO_SHARDS,
                capturedCapabilities,
            )
            assertEquals("Artemis/${BuildConfig.VERSION_NAME}", capturedSoftwareVersion)
            (result as StreamingSessionStartResult.Started).handle.close()
            assertTrue(actorClosed)

            assertEquals(
                StreamingSessionStartResult.UnknownHost,
                runtime.startStreamingSessionForPairedHost(ByteArray(16)),
            )
            assertThrows(IllegalArgumentException::class.java) {
                runtime.startStreamingSessionForPairedHost(ByteArray(15))
            }
        } finally {
            runtime.close()
        }
    }

    /**
     * Verifies a broken directory cannot substitute keys, overrun a list bound, or duplicate a
     * cryptographic Host ID across public results.
     */
    @Test
    fun malformedEndpointDirectoryFailsClosed() {
        val otherHostId = HOST_ID.clone().also { it[0] = 3 }
        val mismatched =
            object : PairedHostEndpointDirectory {
                override fun loadEndpoint(hostId: ByteArray): PairedHostEndpoint = PairedHostEndpoint(otherHostId, "wrong.example", 47989)

                override fun listEndpoints(maximumResults: Int): List<PairedHostEndpoint> = emptyList()
            }
        val mismatchRuntime =
            QuicSecurityRuntime.forTest(
                FakeActorFactory(),
                endpointDirectory = mismatched,
            )
        try {
            assertThrows(IllegalStateException::class.java) {
                mismatchRuntime.getPairedHostEndpoint(HOST_ID)
            }
        } finally {
            mismatchRuntime.close()
        }

        val endpoint = PairedHostEndpoint(HOST_ID, "host.example", 47989)
        val malformedList =
            object : PairedHostEndpointDirectory {
                override fun loadEndpoint(hostId: ByteArray): PairedHostEndpoint? = null

                override fun listEndpoints(maximumResults: Int): List<PairedHostEndpoint> = listOf(endpoint, endpoint)
            }
        val listRuntime =
            QuicSecurityRuntime.forTest(
                FakeActorFactory(),
                endpointDirectory = malformedList,
            )
        try {
            assertThrows(IllegalStateException::class.java) {
                listRuntime.listPairedHostEndpoints(1)
            }
            assertThrows(IllegalStateException::class.java) {
                listRuntime.listPairedHostEndpoints(2)
            }
        } finally {
            listRuntime.close()
        }
    }

    /**
     * Test actor factory that snapshots non-secret constructor values.
     */
    private class FakeActorFactory(
        private val startResult: Boolean = true,
        private val failConstruction: Boolean = false,
    ) : PairingSessionActorFactory {
        val actors = ArrayList<FakeActor>()

        override fun create(
            routeHost: String,
            routePort: Int,
            authenticateExistingEndpoint: Boolean,
            invitation: PairingInvitation,
            clientNameUtf8: ByteArray,
            listener: PairingConnectionListener,
        ): PairingSessionActor {
            if (failConstruction) {
                throw IllegalStateException("native unavailable")
            }
            val actor =
                FakeActor(
                    routeHost,
                    routePort,
                    authenticateExistingEndpoint,
                    invitation,
                    String(clientNameUtf8, StandardCharsets.UTF_8),
                    listener,
                    startResult,
                )
            actors.add(actor)
            return actor
        }
    }

    /**
     * Test actor retaining invitation ownership until close or a terminal event.
     */
    private class FakeActor(
        val route: String,
        val port: Int,
        val authenticateExistingEndpoint: Boolean,
        val invitation: PairingInvitation,
        val clientName: String,
        private val listener: PairingConnectionListener,
        private val startResult: Boolean,
    ) : PairingSessionActor {
        val started = AtomicBoolean(false)
        val closed = AtomicBoolean(false)

        override fun start(): Boolean {
            started.set(true)
            return startResult
        }

        override fun close() {
            if (closed.compareAndSet(false, true)) {
                invitation.close()
            }
        }

        fun succeed() {
            invitation.close()
            listener.onEvent(
                PairingConnectionEvent.Succeeded(
                    1,
                    testBinding(),
                    false,
                ),
            )
        }

        fun fail() {
            invitation.close()
            listener.onEvent(
                PairingConnectionEvent.Failed(
                    1,
                    PairingConnectionFailure.HANDSHAKE_FAILED,
                    IllegalStateException("must not escape"),
                ),
            )
        }
    }

    /**
     * Test endpoint directory that intentionally returns its mutable backing order.
     */
    private class FakeEndpointDirectory(
        endpoints: List<PairedHostEndpoint>,
    ) : PairedHostEndpointDirectory {
        private val retained = endpoints.toMutableList()

        override fun loadEndpoint(hostId: ByteArray): PairedHostEndpoint? =
            retained.firstOrNull {
                java.security.MessageDigest.isEqual(hostId, it.hostId)
            }

        override fun listEndpoints(maximumResults: Int): List<PairedHostEndpoint> = retained.take(maximumResults)
    }

    private companion object {
        const val HOST_UUID = "01020304-0506-0708-090a-0b0c0d0e0f10"
        val HOST_ID = ByteArray(16) { (it + 1).toByte() }
        val TOKEN_ID = ByteArray(16) { (it + 17).toByte() }
        val SECRET = ByteArray(32) { (it + 33).toByte() }
        val HOST_IDENTITY = ByteArray(32) { (it + 65).toByte() }

        fun invitationUri(hostHint: String?): String {
            val payload = ByteArray(97)
            payload[0] = 1
            System.arraycopy(HOST_ID, 0, payload, 1, HOST_ID.size)
            System.arraycopy(TOKEN_ID, 0, payload, 17, TOKEN_ID.size)
            System.arraycopy(SECRET, 0, payload, 33, SECRET.size)
            System.arraycopy(HOST_IDENTITY, 0, payload, 65, HOST_IDENTITY.size)
            val encodedPayload =
                Base64.getUrlEncoder().withoutPadding().encodeToString(payload)
            val encodedHint =
                hostHint
                    ?.let {
                        "&host=" +
                            Base64
                                .getUrlEncoder()
                                .withoutPadding()
                                .encodeToString(it.toByteArray(StandardCharsets.UTF_8))
                    }.orEmpty()
            return "sunshine://pair/v1/$HOST_UUID?port=47989$encodedHint#$encodedPayload"
        }

        fun testBinding(): HostSecurityBinding =
            HostSecurityBinding(
                HOST_ID,
                HOST_IDENTITY,
                ByteArray(16) { (it + 97).toByte() },
                "test-alias",
                CredentialScheme.ECDSA_P256_SHA256,
                ByteArray(32) { (it + 113).toByte() },
                1,
                1,
                0x7f,
                HostSecurityBinding.VISIBILITY_SHARED,
                null,
            )

        fun drain(callbacks: ArrayDeque<Runnable>) {
            while (callbacks.isNotEmpty()) {
                callbacks.removeFirst().run()
            }
        }
    }
}
