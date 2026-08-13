package com.limelight.nvstream.quic

import com.limelight.nvstream.quic.transport.DirectInputSendConfig
import com.limelight.nvstream.quic.transport.QuicNativeStatus
import com.limelight.nvstream.quic.transport.QuicTransport
import com.limelight.nvstream.quic.transport.QuicTransportConfig
import com.limelight.nvstream.quic.transport.QuicTransportEvent
import com.limelight.nvstream.quic.transport.QuicTransportListener
import com.limelight.nvstream.quic.transport.QuicTransportProfile
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.PublicKey
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * Exercises proof-first Pairing admission without loading JNI or Android Keystore.
 */
class PairingQuicConnectionActorTest {
    /**
     * Verifies fragmented exact response handling, proof-first FIN, durable activation ordering,
     * normal transport close, and cleanup of every actor-owned payload.
     */
    @Test
    fun fragmentedSuccessActivatesBeforePublicationAndClearsPayloads() {
        val fixture = Fixture()
        try {
            fixture.startThroughProof()
            assertTrue(fixture.transport.lastSendFin.get())
            assertEquals(0, fixture.persistence.activateCalls.get())

            fixture.transport.emitData(0, ByteArray(50) { 1 }, fin = false)
            fixture.transport.emitSendComplete()
            fixture.transport.emitData(50, ByteArray(103) { 2 }, fin = true)

            assertTrue(waitUntil { fixture.succeeded.get() != null })
            val succeeded = requireNotNull(fixture.succeeded.get())
            assertFalse(succeeded.recoveredExisting)
            assertEquals(1, fixture.persistence.activateCalls.get())
            assertTrue(fixture.publicationObservedActivation.get())
            assertTrue(succeeded.binding.contentEquals(fixture.persistence.existing.get()))
            assertArrayEquals(fixture.hostId, succeeded.binding.hostId)
            assertArrayEquals(fixture.hostIdentity, succeeded.binding.hostIdentity)
            assertArrayEquals(fixture.principalId, succeeded.binding.principalId)
            assertEquals(1L, succeeded.binding.credentialEpoch)
            assertEquals(7L, succeeded.binding.observedAuthorizationGeneration)
            assertEquals(0x7fL, succeeded.binding.observedAcl)
            assertNull(succeeded.binding.legacyRouteUuid)
            val endpoint = requireNotNull(fixture.persistence.activatedEndpoint.get())
            assertArrayEquals(fixture.hostId, endpoint.hostId)
            assertEquals("host.example", endpoint.routeHost)
            assertEquals(47989, endpoint.quicPort)
            assertEquals(0, fixture.persistence.discardCalls.get())
            assertEquals(1, fixture.transport.closeCalls.get())
            assertEquals(0x1000L, fixture.transport.lastCloseCode.get())
            assertNull(fixture.failed.get())
            assertSecretAndPayloadCleanup(fixture)
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies a native pin inconsistency fails before proof scheduling or stream output.
     */
    @Test
    fun handshakePinMismatchDeletesCandidateAndFailsClosed() {
        val fixture = Fixture()
        try {
            assertTrue(fixture.actor.start())
            assertTrue(waitUntil { fixture.transport.started.get() })
            fixture.transport.emitHandshake(ByteArray(32) { 99 })

            assertFailure(fixture, PairingConnectionFailure.HANDSHAKE_FAILED)
            assertNull(fixture.proofs.pending.get())
            assertNull(fixture.transport.lastSend.get())
            assertEquals(1, fixture.persistence.discardCalls.get())
            assertEquals(0x1001L, fixture.transport.lastCloseCode.get())
            assertSecretAndPayloadCleanup(fixture)
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies Pairing never accepts a TLS ticket event even if a transport violates its fixed
     * no-resumption profile contract.
     */
    @Test
    fun resumptionTicketEventFailsPairingClosed() {
        val fixture = Fixture()
        try {
            assertTrue(fixture.actor.start())
            assertTrue(waitUntil { fixture.transport.started.get() })
            fixture.transport.emitResumptionTicket(byteArrayOf(1, 2, 3))

            assertFailure(fixture, PairingConnectionFailure.PROTOCOL_FAILED)
            assertNull(fixture.proofs.pending.get())
            assertEquals(1, fixture.persistence.discardCalls.get())
            assertEquals(0x1001L, fixture.transport.lastCloseCode.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies signing failure sends no partial Pair Control Lane bytes and deletes the candidate.
     */
    @Test
    fun signingFailureSendsNothingAndDeletesCandidate() {
        val fixture = Fixture()
        try {
            assertTrue(fixture.actor.start())
            assertTrue(waitUntil { fixture.transport.started.get() })
            fixture.transport.emitHandshake(fixture.hostIdentity)
            assertTrue(waitUntil { fixture.proofs.pending.get() != null })
            fixture.proofs.fail(IllegalStateException("keystore failed"))

            assertFailure(fixture, PairingConnectionFailure.CLIENT_PROOF_FAILED)
            assertNull(fixture.transport.lastSend.get())
            assertEquals(1, fixture.persistence.discardCalls.get())
            assertEquals(0x1002L, fixture.transport.lastCloseCode.get())
            assertSecretAndPayloadCleanup(fixture)
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies native start rejection and an asynchronous pre-admission close both destroy the
     * candidate and invitation without publishing partial success.
     */
    @Test
    fun startRejectionAndTransportCloseCleanUnactivatedState() {
        val rejected = Fixture()
        rejected.transport.startResult = false
        try {
            assertTrue(rejected.actor.start())
            assertFailure(rejected, PairingConnectionFailure.START_FAILED)
            assertEquals(1, rejected.persistence.discardCalls.get())
            assertSecretAndPayloadCleanup(rejected)
        } finally {
            rejected.close()
        }

        val closed = Fixture()
        try {
            assertTrue(closed.actor.start())
            assertTrue(waitUntil { closed.transport.started.get() })
            closed.transport.emitClosed()
            assertFailure(closed, PairingConnectionFailure.TRANSPORT_CLOSED)
            assertEquals(1, closed.persistence.discardCalls.get())
            assertSecretAndPayloadCleanup(closed)
        } finally {
            closed.close()
        }
    }

    /**
     * Verifies a persistence implementation cannot substitute a credential from another Host.
     */
    @Test
    fun nonCanonicalCredentialAliasIsRejectedBeforeNetwork() {
        val fixture =
            Fixture(
                candidateCredential =
                    createCredential(
                        CREDENTIAL_SPKI,
                        alias = "credential-for-another-host",
                    ),
            )
        try {
            assertTrue(fixture.actor.start())
            assertFailure(fixture, PairingConnectionFailure.CREDENTIAL_FAILED)
            assertFalse(fixture.transport.started.get())
            assertEquals(1, fixture.persistence.discardCalls.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies early data, gaps, premature FIN, missing final FIN, and overlong responses fail.
     */
    @Test
    fun responseOffsetEarlyAndFinViolationsFailClosed() {
        val violations: List<(FakeTransport) -> Unit> =
            listOf(
                { it.emitData(0, byteArrayOf(1), fin = false, early = true) },
                { it.emitData(1, byteArrayOf(1), fin = false) },
                { it.emitData(0, byteArrayOf(1), fin = true) },
                { it.emitData(0, ByteArray(153), fin = false) },
                { it.emitData(0, ByteArray(154), fin = true) },
            )
        for (violation in violations) {
            val fixture = Fixture()
            try {
                fixture.startThroughProof()
                violation(fixture.transport)
                assertFailure(fixture, PairingConnectionFailure.PROTOCOL_FAILED)
                assertEquals(0, fixture.persistence.activateCalls.get())
                assertEquals(1, fixture.persistence.discardCalls.get())
            } finally {
                fixture.close()
            }
        }
    }

    /**
     * Verifies reverse response Host ID is checked again before durable activation.
     */
    @Test
    fun responseHostMismatchNeverActivates() {
        val fixture = Fixture(responseHostId = ByteArray(16) { 44 })
        try {
            fixture.startThroughProof()
            fixture.transport.emitSendComplete()
            fixture.transport.emitData(0, ByteArray(153), fin = true)

            assertFailure(fixture, PairingConnectionFailure.PROTOCOL_FAILED)
            assertEquals(0, fixture.persistence.activateCalls.get())
            assertEquals(1, fixture.persistence.discardCalls.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies wrong or failed native send completions prevent activation.
     */
    @Test
    fun invalidSendCompletionNeverActivates() {
        for (
        (tag, status) in
        listOf(
            2L to QuicNativeStatus.SUCCESS,
            1L to QuicNativeStatus.TRANSPORT_FAILURE,
        )
        ) {
            val fixture = Fixture()
            try {
                fixture.startThroughProof()
                fixture.transport.emitSendComplete(tag, status)
                assertFailure(fixture, PairingConnectionFailure.PROTOCOL_FAILED)
                assertEquals(0, fixture.persistence.activateCalls.get())
                assertEquals(1, fixture.persistence.discardCalls.get())
            } finally {
                fixture.close()
            }
        }
    }

    /**
     * Verifies a conflicting durable activation does not publish success and deletes only the
     * unactivated candidate.
     */
    @Test
    fun activationConflictFailsAndDeletesCandidate() {
        val fixture = Fixture()
        fixture.persistence.activationFailure = IllegalStateException("binding conflict")
        try {
            fixture.startThroughProof()
            fixture.transport.emitSendComplete()
            fixture.transport.emitData(0, ByteArray(153), fin = true)

            assertFailure(fixture, PairingConnectionFailure.ACTIVATION_FAILED)
            assertNull(fixture.succeeded.get())
            assertEquals(1, fixture.persistence.activateCalls.get())
            assertNull(fixture.persistence.activatedEndpoint.get())
            assertEquals(1, fixture.persistence.discardCalls.get())
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies silent TLS and stalled proof work are reclaimed by their independent deadlines.
     */
    @Test
    fun connectionAndAdmissionTimeoutsDeleteCandidate() {
        val silent = Fixture(connectionTimeoutMillis = 40)
        try {
            assertTrue(silent.actor.start())
            assertTrue(waitUntil { silent.transport.started.get() })
            assertFailure(
                silent,
                PairingConnectionFailure.CONNECTION_TIMED_OUT,
                timeoutMillis = 2_000,
            )
            assertEquals(1, silent.persistence.discardCalls.get())
            assertEquals(0x1005L, silent.transport.lastCloseCode.get())
        } finally {
            silent.close()
        }

        val stalledProof = Fixture(admissionTimeoutMillis = 40)
        try {
            assertTrue(stalledProof.actor.start())
            assertTrue(waitUntil { stalledProof.transport.started.get() })
            stalledProof.transport.emitHandshake(stalledProof.hostIdentity)
            assertTrue(waitUntil { stalledProof.proofs.pending.get() != null })
            assertFailure(
                stalledProof,
                PairingConnectionFailure.ADMISSION_TIMED_OUT,
                timeoutMillis = 2_000,
            )
            assertTrue(stalledProof.proofs.cancelled.get())
            assertTrue(stalledProof.proofs.cancelGenerationCalls.get() > 0)
            assertEquals(1, stalledProof.persistence.discardCalls.get())
        } finally {
            stalledProof.close()
        }
    }

    /**
     * Verifies two concurrent actors cannot share a Host alias and the losing actor never starts
     * its network transport.
     */
    @Test
    fun concurrentHostReservationRejectsSecondActorBeforeNetwork() {
        val reservations = BoundedPairingReservationRegistry(2)
        val first = Fixture(reservationRegistry = reservations)
        val second = Fixture(reservationRegistry = reservations)
        try {
            assertTrue(first.actor.start())
            assertTrue(waitUntil { first.transport.started.get() })
            first.transport.emitHandshake(first.hostIdentity)
            assertTrue(waitUntil { first.proofs.pending.get() != null })

            assertTrue(second.actor.start())
            assertFailure(second, PairingConnectionFailure.PAIRING_IN_PROGRESS)
            assertFalse(second.transport.started.get())
            assertEquals(0, second.persistence.createCalls.get())
            assertEquals(0, second.persistence.discardCalls.get())

            first.actor.close()
            assertTrue(waitUntil { first.transport.closeCalls.get() == 1 })
            assertEquals(1, first.persistence.discardCalls.get())
        } finally {
            first.close()
            second.close()
        }
    }

    /**
     * Verifies actor queue saturation closes native immediately and still lets the serialized
     * owner delete its candidate and clear invitation material without a concurrent buffer race.
     */
    @Test
    fun queueSaturationFallbackStillCompletesOwnedCleanup() {
        val fixture = Fixture(actorQueueCapacity = 1)
        val prepareEntered = CountDownLatch(1)
        val allowPrepareReturn = CountDownLatch(1)
        fixture.codec.prepareAction = {
            prepareEntered.countDown()
            allowPrepareReturn.await(5, TimeUnit.SECONDS)
        }
        try {
            assertTrue(fixture.actor.start())
            assertTrue(prepareEntered.await(5, TimeUnit.SECONDS))

            fixture.transport.emitHandshake(fixture.hostIdentity)
            fixture.transport.emitHandshake(fixture.hostIdentity)
            assertTrue(waitUntil { fixture.transport.closeCalls.get() == 1 })

            allowPrepareReturn.countDown()
            assertTrue(waitUntil { fixture.persistence.discardCalls.get() == 1 })
            assertFalse(fixture.transport.started.get())
            assertNull(fixture.succeeded.get())
            assertNull(fixture.failed.get())
            assertSecretAndPayloadCleanup(fixture)
        } finally {
            allowPrepareReturn.countDown()
            fixture.close()
        }
    }

    /**
     * Verifies caller close during proof work cancels work, closes native once, destroys the
     * invitation and request, and deletes the candidate once.
     */
    @Test
    fun callerCloseDuringProofCleansEverythingExactlyOnce() {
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
            assertTrue(waitUntil { fixture.persistence.discardCalls.get() == 1 })
            assertNull(fixture.succeeded.get())
            assertNull(fixture.failed.get())
            assertSecretAndPayloadCleanup(fixture)
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies a slow Keystore deletion cannot delay native close after proof cancellation and
     * volatile-secret destruction.
     */
    @Test
    fun nativeClosesBeforePotentiallyBlockingCredentialDeletion() {
        val fixture = Fixture()
        val discardEntered = CountDownLatch(1)
        val allowDiscardReturn = CountDownLatch(1)
        fixture.persistence.discardAction = {
            discardEntered.countDown()
            allowDiscardReturn.await(5, TimeUnit.SECONDS)
        }
        try {
            assertTrue(fixture.actor.start())
            assertTrue(waitUntil { fixture.transport.started.get() })
            fixture.transport.emitHandshake(ByteArray(32) { 99 })
            assertTrue(discardEntered.await(5, TimeUnit.SECONDS))

            assertEquals(1, fixture.transport.closeCalls.get())
            assertNull(fixture.failed.get())
            allowDiscardReturn.countDown()
            assertFailure(fixture, PairingConnectionFailure.HANDSHAKE_FAILED)
        } finally {
            allowDiscardReturn.countDown()
            fixture.close()
        }
    }

    /**
     * Verifies close racing a committed activation suppresses publication but never deletes the
     * newly activated binding key.
     */
    @Test
    fun closeRaceAfterStoreCommitNeverDeletesActivatedKey() {
        val fixture = Fixture()
        val committed = CountDownLatch(1)
        val allowActivationReturn = CountDownLatch(1)
        fixture.persistence.activationAction = {
            committed.countDown()
            allowActivationReturn.await(5, TimeUnit.SECONDS)
        }
        try {
            fixture.startThroughProof()
            fixture.transport.emitSendComplete()
            fixture.transport.emitData(0, ByteArray(153), fin = true)
            assertTrue(committed.await(5, TimeUnit.SECONDS))

            fixture.actor.close()
            allowActivationReturn.countDown()

            assertTrue(waitUntil { fixture.transport.closeCalls.get() == 1 })
            assertNotNull(fixture.persistence.existing.get())
            assertEquals(0, fixture.persistence.discardCalls.get())
            assertNull(fixture.succeeded.get())
            assertNull(fixture.failed.get())
        } finally {
            allowActivationReturn.countDown()
            fixture.close()
        }
    }

    /**
     * Verifies an exact durable result is recovered locally without trusting a new route hint,
     * while a changed Host Identity is refused before network and Keystore creation.
     */
    @Test
    fun exactExistingBindingRecoversButConflictingPinIsRefusedBeforeNetwork() {
        val recoveredFixture = Fixture()
        val existing = recoveredFixture.completeBinding()
        recoveredFixture.persistence.existing.set(existing)
        recoveredFixture.persistence.activatedEndpoint.set(
            PairedHostEndpoint(recoveredFixture.hostId, "stale.example", 48000),
        )
        try {
            assertTrue(recoveredFixture.actor.start())
            assertTrue(waitUntil { recoveredFixture.succeeded.get() != null })
            val result = requireNotNull(recoveredFixture.succeeded.get())
            assertTrue(result.recoveredExisting)
            assertTrue(existing.contentEquals(result.binding))
            assertFalse(recoveredFixture.transport.started.get())
            assertEquals(1, recoveredFixture.persistence.validateCalls.get())
            assertEquals(0, recoveredFixture.persistence.activateCalls.get())
            val retainedEndpoint =
                requireNotNull(recoveredFixture.persistence.activatedEndpoint.get())
            assertEquals("stale.example", retainedEndpoint.routeHost)
            assertEquals(48000, retainedEndpoint.quicPort)
            assertEquals(0, recoveredFixture.persistence.createCalls.get())
            assertEquals(0, recoveredFixture.persistence.discardCalls.get())
            assertEquals(1, recoveredFixture.transport.closeCalls.get())
        } finally {
            recoveredFixture.close()
        }

        val conflictingFixture = Fixture()
        val conflicting =
            HostSecurityBinding(
                conflictingFixture.hostId,
                ByteArray(32) { 91 },
                conflictingFixture.principalId,
                "other-key",
                CredentialScheme.ECDSA_P256_SHA256,
                ByteArray(32) { 92 },
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY,
                null,
            )
        conflictingFixture.persistence.existing.set(conflicting)
        try {
            assertTrue(conflictingFixture.actor.start())
            assertFailure(conflictingFixture, PairingConnectionFailure.HOST_CONFLICT)
            assertFalse(conflictingFixture.transport.started.get())
            assertEquals(0, conflictingFixture.persistence.validateCalls.get())
            assertEquals(0, conflictingFixture.persistence.createCalls.get())
            assertEquals(0, conflictingFixture.persistence.discardCalls.get())
        } finally {
            conflictingFixture.close()
        }
    }

    /**
     * Verifies an existing binding destroys invitation secrets before networking, refreshes its
     * routing cache only after pinned Pair-ALPN TLS, and reports a network-backed, non-recovered
     * success even when the native callback is reentrant from transport start.
     */
    @Test
    fun existingEndpointRefreshAuthenticatesTlsBeforeExactlyOneUpdate() {
        val fixture = Fixture(authenticateExistingEndpoint = true)
        val existing = fixture.completeBinding()
        fixture.persistence.existing.set(existing)
        fixture.persistence.activatedEndpoint.set(
            PairedHostEndpoint(fixture.hostId, "stale.example", 48000),
        )
        fixture.transport.startAction = {
            assertEquals(0, fixture.persistence.activateCalls.get())
            assertEquals(0, fixture.codec.prepareCalls.get())
            assertNull(fixture.proofs.pending.get())
            assertNull(fixture.transport.lastSend.get())
            assertTrue(
                runCatching {
                    fixture.invitation.copyInvitationSecret()
                }.exceptionOrNull() is IllegalStateException,
            )
            fixture.transport.emitHandshake(fixture.hostIdentity)
        }
        try {
            assertTrue(fixture.actor.start())
            assertTrue(waitUntil { fixture.succeeded.get() != null })

            val result = requireNotNull(fixture.succeeded.get())
            assertFalse(result.recoveredExisting)
            assertEquals(1, fixture.persistence.validateCalls.get())
            assertEquals(1, fixture.persistence.activateCalls.get())
            assertEquals(0, fixture.persistence.createCalls.get())
            assertEquals(0, fixture.codec.prepareCalls.get())
            assertNull(fixture.proofs.pending.get())
            assertNull(fixture.transport.lastSend.get())
            val refreshed = requireNotNull(fixture.persistence.activatedEndpoint.get())
            assertEquals("host.example", refreshed.routeHost)
            assertEquals(47989, refreshed.quicPort)
            assertEquals(1, fixture.transport.closeCalls.get())
            assertTrue(
                runCatching {
                    fixture.invitation.copyInvitationSecret()
                }.exceptionOrNull() is IllegalStateException,
            )
        } finally {
            fixture.close()
        }
    }

    /**
     * Verifies malformed identity material, native close, timeout, and persistence failure never
     * replace an existing routing cache.
     */
    @Test
    fun existingEndpointRefreshFailuresNeverUpdateCache() {
        fun verifyFailure(
            fixture: Fixture,
            reason: PairingConnectionFailure,
            expectedActivateCalls: Int = 0,
            trigger: (Fixture) -> Unit,
        ) {
            val existing = fixture.completeBinding()
            fixture.persistence.existing.set(existing)
            fixture.persistence.activatedEndpoint.set(
                PairedHostEndpoint(fixture.hostId, "stale.example", 48000),
            )
            try {
                assertTrue(fixture.actor.start())
                assertTrue(waitUntil { fixture.transport.started.get() })
                assertEquals(0, fixture.persistence.activateCalls.get())
                trigger(fixture)
                assertFailure(fixture, reason)
                assertEquals(expectedActivateCalls, fixture.persistence.activateCalls.get())
                val retained = requireNotNull(fixture.persistence.activatedEndpoint.get())
                assertEquals("stale.example", retained.routeHost)
                assertEquals(48000, retained.quicPort)
                assertEquals(0, fixture.codec.prepareCalls.get())
                assertNull(fixture.proofs.pending.get())
                assertNull(fixture.transport.lastSend.get())
            } finally {
                fixture.close()
            }
        }

        verifyFailure(
            Fixture(authenticateExistingEndpoint = true),
            PairingConnectionFailure.HANDSHAKE_FAILED,
        ) {
            it.transport.emitHandshake(ByteArray(32) { 99 })
        }
        verifyFailure(
            Fixture(authenticateExistingEndpoint = true),
            PairingConnectionFailure.HANDSHAKE_FAILED,
        ) {
            it.transport.emitHandshake(it.hostIdentity, ByteArray(31))
        }
        verifyFailure(
            Fixture(authenticateExistingEndpoint = true),
            PairingConnectionFailure.TRANSPORT_CLOSED,
        ) {
            it.transport.emitClosed()
        }
        val rejectedStart = Fixture(authenticateExistingEndpoint = true)
        rejectedStart.transport.startResult = false
        verifyFailure(
            rejectedStart,
            PairingConnectionFailure.START_FAILED,
        ) {
            // Native start rejection is synchronous and requires no callback.
        }
        verifyFailure(
            Fixture(
                authenticateExistingEndpoint = true,
                connectionTimeoutMillis = 20,
            ),
            PairingConnectionFailure.CONNECTION_TIMED_OUT,
        ) {
            // Leaving the authenticated refresh idle must trip the connection deadline.
        }
        val activationFailure = Fixture(authenticateExistingEndpoint = true)
        activationFailure.persistence.activationFailure =
            IllegalStateException("endpoint transaction failed")
        verifyFailure(
            activationFailure,
            PairingConnectionFailure.ACTIVATION_FAILED,
            expectedActivateCalls = 1,
        ) {
            it.transport.emitHandshake(it.hostIdentity)
        }

        val reentrantClose = Fixture(authenticateExistingEndpoint = true)
        reentrantClose.persistence.existing.set(reentrantClose.completeBinding())
        reentrantClose.persistence.activatedEndpoint.set(
            PairedHostEndpoint(reentrantClose.hostId, "stale.example", 48000),
        )
        reentrantClose.transport.startAction = {
            reentrantClose.actor.close()
        }
        try {
            assertTrue(reentrantClose.actor.start())
            assertTrue(waitUntil { reentrantClose.transport.closeCalls.get() == 1 })
            assertEquals(0, reentrantClose.persistence.activateCalls.get())
            assertNull(reentrantClose.succeeded.get())
            assertNull(reentrantClose.failed.get())
            val retained = requireNotNull(reentrantClose.persistence.activatedEndpoint.get())
            assertEquals("stale.example", retained.routeHost)
            assertEquals(48000, retained.quicPort)
        } finally {
            reentrantClose.close()
        }
    }

    /**
     * Verifies the registry is globally bounded and releases leases idempotently.
     */
    @Test
    fun reservationRegistryIsBoundedAndLeaseReleaseIsIdempotent() {
        val registry = BoundedPairingReservationRegistry(1)
        val firstId = ByteArray(16) { 1 }
        val firstPin = ByteArray(32) { 2 }
        val lease = registry.tryReserve(firstId, firstPin)
        assertNotNull(lease)
        assertNull(registry.tryReserve(firstId, firstPin))
        assertNull(registry.tryReserve(ByteArray(16) { 3 }, ByteArray(32) { 4 }))

        lease!!.close()
        lease.close()
        val replacement = registry.tryReserve(ByteArray(16) { 3 }, ByteArray(32) { 4 })
        assertNotNull(replacement)
        replacement!!.close()
    }

    /**
     * Verifies invalid Client display-name bytes are refused without constructing an actor.
     */
    @Test
    fun invalidClientNameIsRejected() {
        for (invalidName in listOf(byteArrayOf(0xc3.toByte()), byteArrayOf(0))) {
            val invitation = newInvitation()
            try {
                val failure =
                    runCatching {
                        PairingQuicConnectionActor(
                            "host.example",
                            47989,
                            false,
                            invitation,
                            invalidName,
                            FakePersistence(
                                createCredential(
                                    ByteArray(32) { (it + 80).toByte() },
                                ),
                            ),
                            FakeProofScheduler(),
                            {},
                        )
                    }.exceptionOrNull()
                assertTrue(failure is IllegalArgumentException)
                assertArrayEquals(SECRET, invitation.copyInvitationSecret())
            } finally {
                invitation.close()
            }
        }
    }

    private class Fixture(
        responseHostId: ByteArray? = null,
        connectionTimeoutMillis: Long = 1_000,
        admissionTimeoutMillis: Long = 1_000,
        reservationRegistry: PairingReservationRegistry =
            BoundedPairingReservationRegistry(4),
        candidateCredential: ClientCredential? = null,
        actorQueueCapacity: Int = 32,
        authenticateExistingEndpoint: Boolean = false,
    ) {
        val hostId = HOST_ID.clone()
        val hostIdentity = HOST_IDENTITY.clone()
        val principalId = PRINCIPAL_ID.clone()
        val invitation = newInvitation()
        val credential = candidateCredential ?: createCredential(CREDENTIAL_SPKI)
        val persistence = FakePersistence(credential)
        val transport = FakeTransport()
        val proofs = FakeProofScheduler()
        val codec = FakePairingCodec(responseHostId ?: hostId, principalId)
        val succeeded = AtomicReference<PairingConnectionEvent.Succeeded?>()
        val failed = AtomicReference<PairingConnectionEvent.Failed?>()
        val publicationObservedActivation = AtomicBoolean(false)
        val scheduler = ScheduledThreadPoolExecutor(1)
        val actor =
            PairingQuicConnectionActor(
                "HOST.EXAMPLE",
                47989,
                authenticateExistingEndpoint,
                invitation,
                "Artemis test".toByteArray(),
                persistence,
                proofs,
                {
                    when (it) {
                        is PairingConnectionEvent.Succeeded -> {
                            publicationObservedActivation.set(
                                persistence.existing.get()?.contentEquals(it.binding) == true,
                            )
                            succeeded.set(it)
                        }

                        is PairingConnectionEvent.Failed -> {
                            failed.set(it)
                        }
                    }
                },
                QuicTransportFactory {
                    transport.listener = it
                    transport
                },
                codec,
                reservationRegistry,
                actorQueueCapacity = actorQueueCapacity,
                connectionTimeoutMillis = connectionTimeoutMillis,
                admissionTimeoutMillis = admissionTimeoutMillis,
                scheduler = scheduler,
            )

        fun startThroughProof() {
            assertTrue(actor.start())
            assertTrue(waitUntil { transport.started.get() })
            transport.emitHandshake(hostIdentity)
            assertTrue(waitUntil { proofs.pending.get() != null })
            proofs.succeed(byteArrayOf(9, 8, 7))
            assertTrue(waitUntil { transport.lastSend.get() != null })
        }

        fun completeBinding(): HostSecurityBinding =
            HostSecurityBinding(
                hostId,
                hostIdentity,
                principalId,
                credential.alias,
                credential.scheme,
                credential.digest,
                1,
                7,
                0x7f,
                HostSecurityBinding.VISIBILITY_SHARED,
                null,
            )

        fun close() {
            actor.close()
            scheduler.shutdownNow()
            scheduler.awaitTermination(5, TimeUnit.SECONDS)
        }
    }

    private class FakePersistence(
        private val candidate: ClientCredential,
    ) : PairingSecurityPersistence {
        val existing = AtomicReference<HostSecurityBinding?>()
        val validateCalls = AtomicInteger()
        val createCalls = AtomicInteger()
        val activateCalls = AtomicInteger()
        val discardCalls = AtomicInteger()
        val activatedEndpoint = AtomicReference<PairedHostEndpoint?>()
        var activationFailure: Throwable? = null
        var activationAction: ((HostSecurityBinding) -> Unit)? = null
        var discardAction: (() -> Unit)? = null

        override fun loadBinding(hostId: ByteArray): HostSecurityBinding? = existing.get()

        override fun validateActivatedCredential(binding: HostSecurityBinding) {
            validateCalls.incrementAndGet()
            check(binding.keyAlias == candidate.alias)
            assertArrayEquals(candidate.digest, binding.credentialDigest)
        }

        override fun getOrCreateCredential(
            hostId: ByteArray,
            hostIdentity: ByteArray,
        ): ClientCredential {
            createCalls.incrementAndGet()
            return candidate
        }

        override fun activate(
            binding: HostSecurityBinding,
            endpoint: PairedHostEndpoint,
        ) {
            activateCalls.incrementAndGet()
            activationFailure?.let { throw it }
            val prior = existing.get()
            if (prior != null && !prior.contentEquals(binding)) {
                throw IllegalStateException("binding conflict")
            }
            existing.set(binding)
            activatedEndpoint.set(endpoint)
            activationAction?.invoke(binding)
        }

        override fun discardUnlessActivated(
            hostId: ByteArray,
            credential: ClientCredential,
        ) {
            val binding = existing.get()
            if (binding != null && binding.keyAlias == credential.alias) {
                return
            }
            discardCalls.incrementAndGet()
            discardAction?.invoke()
        }
    }

    private class FakeTransport : QuicTransport {
        override val generation: Long = 91
        lateinit var listener: QuicTransportListener
        val started = AtomicBoolean(false)
        val closeCalls = AtomicInteger()
        val lastSend = AtomicReference<ByteArray?>()
        val lastSendFin = AtomicBoolean(false)
        val lastCloseCode = AtomicReference<Long?>()
        private val eventSequence = AtomicInteger(1)
        var startResult = true
        var startAction: (() -> Unit)? = null

        override fun start(config: QuicTransportConfig): Boolean {
            assertEquals("host.example", config.host)
            assertEquals(47989, config.port)
            assertEquals(QuicTransportProfile.PAIRING, config.profile)
            assertArrayEquals(HOST_IDENTITY, config.getExpectedHostSpkiSha256())
            started.set(true)
            startAction?.invoke()
            return startResult
        }

        override fun sendStream0(
            data: ByteArray,
            fin: Boolean,
            tag: Long,
        ): Boolean {
            assertEquals(1L, tag)
            lastSend.set(data.clone())
            lastSendFin.set(fin)
            return true
        }

        override fun promote(): Boolean = throw AssertionError("Pairing transport must never be promoted")

        override fun configureDirectInputSender(config: DirectInputSendConfig): Boolean = false

        override fun sendDirectInputReliable(frame: ByteArray): Boolean = false

        override fun sendDirectInputDatagram(datagram: ByteArray): Boolean = false

        override fun sendDirectMicDatagram(datagram: ByteArray): Boolean = false

        override fun close(appCode: Long) {
            closeCalls.incrementAndGet()
            lastCloseCode.set(appCode)
        }

        override fun close() {
            close(0x1000)
        }

        fun emitHandshake(
            pin: ByteArray,
            exporter: ByteArray = ByteArray(32) { (it + 11).toByte() },
        ) {
            listener.onEvent(
                QuicTransportEvent.HandshakeComplete(
                    generation,
                    eventSequence.getAndIncrement().toLong(),
                    exporter,
                    pin.clone(),
                ),
            )
        }

        fun emitSendComplete(
            tag: Long = 1,
            status: Int = QuicNativeStatus.SUCCESS,
        ) {
            listener.onEvent(
                QuicTransportEvent.Stream0SendComplete(
                    generation,
                    eventSequence.getAndIncrement().toLong(),
                    tag,
                    status,
                ),
            )
        }

        fun emitResumptionTicket(ticket: ByteArray) {
            val event =
                QuicTransportEvent.ResumptionTicket(
                    generation,
                    eventSequence.getAndIncrement().toLong(),
                    ticket.clone(),
                )
            try {
                listener.onEvent(event)
            } finally {
                event.clear()
            }
        }

        fun emitData(
            offset: Long,
            bytes: ByteArray,
            fin: Boolean,
            early: Boolean = false,
        ) {
            listener.onEvent(
                QuicTransportEvent.Stream0Data(
                    generation,
                    eventSequence.getAndIncrement().toLong(),
                    offset,
                    bytes,
                    fin,
                    early,
                ),
            )
        }

        fun emitClosed() {
            listener.onEvent(
                QuicTransportEvent.Closed(
                    generation,
                    eventSequence.getAndIncrement().toLong(),
                    QuicNativeStatus.TRANSPORT_FAILURE,
                    0x1000,
                ),
            )
        }
    }

    private class FakeProofScheduler : PairingProofScheduler {
        data class Pending(
            val generation: Long,
            val executor: Executor,
            val callback: ClientProofCallback,
        )

        val pending = AtomicReference<Pending?>()
        val cancelled = AtomicBoolean(false)
        val cancelGenerationCalls = AtomicInteger()
        var lastAdmissionHash = ByteArray(0)

        override fun submit(
            generation: Long,
            invitation: PairingInvitation,
            credential: ClientCredential,
            exporter: ByteArray,
            admissionHash: ByteArray,
            callbackExecutor: Executor,
            callback: ClientProofCallback,
        ): PairingProofCancellation {
            assertEquals(32, exporter.size)
            assertArrayEquals(HOST_ID, invitation.hostId)
            assertArrayEquals(HOST_IDENTITY, invitation.hostIdentity)
            lastAdmissionHash = admissionHash.clone()
            pending.set(Pending(generation, callbackExecutor, callback))
            return PairingProofCancellation { cancelled.compareAndSet(false, true) }
        }

        override fun cancelGeneration(generation: Long): Int {
            cancelGenerationCalls.incrementAndGet()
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
                        ClientProofKind.PAIRING,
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
                        ClientProofKind.PAIRING,
                        cause,
                    ),
                )
            }
        }
    }

    private class FakePairingCodec(
        private val responseHostId: ByteArray,
        private val principalId: ByteArray,
    ) : PairingAdmissionCodec {
        val admissionHash = ByteArray(32) { (it + 5).toByte() }
        val admission = byteArrayOf(2, 4, 6, 8)
        val batch = byteArrayOf(1, 3, 5, 7, 9)
        val lastRequest = AtomicReference<PairingAdmissionRequest?>()
        val lastClientNameReference = AtomicReference(ByteArray(0))
        val assembledProofReference = AtomicReference(ByteArray(0))
        val assembledAdmissionReference = AtomicReference(ByteArray(0))
        val returnedBatchReference = AtomicReference(ByteArray(0))
        val decodedResponseReference = AtomicReference(ByteArray(0))
        val prepareCalls = AtomicInteger()
        var prepareAction: (() -> Unit)? = null

        override fun prepare(
            invitation: PairingInvitation,
            clientNameUtf8: ByteArray,
        ): PairingAdmissionRequest {
            prepareCalls.incrementAndGet()
            prepareAction?.invoke()
            assertArrayEquals(SECRET, invitation.copyInvitationSecret())
            lastClientNameReference.set(clientNameUtf8)
            return PairingAdmissionRequest(admission, admissionHash).also {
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
            assembledProofReference.set(proofPayload)
            assembledAdmissionReference.set(admissionRequest)
            return batch.clone().also {
                returnedBatchReference.set(it)
            }
        }

        override fun decodeResponse(responseBytes: ByteArray): PairingAdmissionResponse {
            assertEquals(153, responseBytes.size)
            decodedResponseReference.set(responseBytes)
            return PairingAdmissionResponse(
                principalId,
                responseHostId,
                0x7f,
                7,
                1,
                HostSecurityBinding.VISIBILITY_SHARED,
            )
        }
    }

    private class FakePublicKey(
        private val spki: ByteArray,
    ) : PublicKey {
        override fun getAlgorithm(): String = "EC"

        override fun getFormat(): String = "X.509"

        override fun getEncoded(): ByteArray = spki.clone()
    }

    private companion object {
        val HOST_ID = ByteArray(16) { (it + 1).toByte() }
        val TOKEN_ID = ByteArray(16) { (it + 17).toByte() }
        val SECRET = ByteArray(32) { (it + 33).toByte() }
        val HOST_IDENTITY = ByteArray(32) { (it + 65).toByte() }
        val PRINCIPAL_ID = ByteArray(16) { (it + 97).toByte() }
        val CREDENTIAL_SPKI = ByteArray(91) { (it + 113).toByte() }

        fun createCredential(
            spki: ByteArray,
            alias: String = ClientCredentialManager.aliasFor(HOST_ID, HOST_IDENTITY),
        ): ClientCredential =
            ClientCredential(
                alias,
                CredentialScheme.ECDSA_P256_SHA256,
                spki,
                FakePublicKey(spki),
            )

        fun newInvitation(): PairingInvitation {
            val payload = ByteArray(97)
            payload[0] = 1
            System.arraycopy(HOST_ID, 0, payload, 1, HOST_ID.size)
            System.arraycopy(TOKEN_ID, 0, payload, 17, TOKEN_ID.size)
            System.arraycopy(SECRET, 0, payload, 33, SECRET.size)
            System.arraycopy(HOST_IDENTITY, 0, payload, 65, HOST_IDENTITY.size)
            val hex = HOST_ID.joinToString("") { "%02x".format(it.toInt() and 0xff) }
            val uuid =
                "${hex.substring(0, 8)}-${hex.substring(8, 12)}-" +
                    "${hex.substring(12, 16)}-${hex.substring(16, 20)}-" +
                    hex.substring(20)
            val encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(payload)
            return PairingInvitation.parse("sunshine://pair/v1/$uuid?port=47989#$encoded")
        }

        fun assertFailure(
            fixture: Fixture,
            reason: PairingConnectionFailure,
            timeoutMillis: Long = 5_000,
        ) {
            assertTrue(waitUntil(timeoutMillis) { fixture.failed.get() != null })
            assertEquals(reason, requireNotNull(fixture.failed.get()).reason)
            assertNull(fixture.succeeded.get())
            assertEquals(1, fixture.transport.closeCalls.get())
        }

        fun assertSecretAndPayloadCleanup(fixture: Fixture) {
            assertTrue(
                runCatching {
                    fixture.invitation.copyInvitationSecret()
                }.exceptionOrNull() is IllegalStateException,
            )
            assertTrue(
                runCatching {
                    requireNotNull(fixture.codec.lastRequest.get()).copyRequestBytes()
                }.exceptionOrNull() is IllegalStateException,
            )
            val payloads =
                listOf(
                    fixture.codec.lastClientNameReference.get(),
                    fixture.codec.assembledProofReference.get(),
                    fixture.codec.assembledAdmissionReference.get(),
                    fixture.codec.returnedBatchReference.get(),
                    fixture.codec.decodedResponseReference.get(),
                )
            for (payload in payloads.filter { it.isNotEmpty() }) {
                assertTrue(payload.all { it == 0.toByte() })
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
