package com.limelight.nvstream.quic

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
     * Test actor factory that snapshots non-secret constructor values.
     */
    private class FakeActorFactory(
        private val startResult: Boolean = true,
        private val failConstruction: Boolean = false,
    ) : PairingSessionActorFactory {
        val actors = ArrayList<FakeActor>()

        override fun create(
            routeHost: String,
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
