package com.limelight.nvstream.quic

import android.content.Context
import android.util.Base64
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.limelight.ArtemisApplication
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume
import org.junit.Test
import org.junit.runner.RunWith
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.util.Arrays
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Opt-in physical-device gate for the production Pairing-to-Streaming security runtime.
 *
 * <p>The gate is skipped unless instrumentation supplies a base64-encoded, freshly issued Pairing
 * Invitation through `invitation_b64`. The invitation is never rendered in an assertion or log.
 * `explicit_route` may optionally override a missing or unsuitable invitation route hint.
 */
@RunWith(AndroidJUnit4::class)
class PairStreamingSmokeInstrumentedTest {
    /**
     * Pair, reconnect, and persist authenticated Host information through the typed request API.
     *
     * <p>The test refuses to touch an existing binding or Keystore alias. When it starts from
     * pristine state, every binding and credential it may create is removed in `finally`, including
     * failure and timeout paths.
     */
    @Test
    fun productionRuntimePairsAndLoadsDisplays() {
        val arguments = InstrumentationRegistry.getArguments()
        val encodedInvitation = arguments.getString(ARGUMENT_INVITATION_BASE64)
        Assume.assumeTrue(
            "Pair-to-Streaming smoke skipped: invitation_b64 was not supplied",
            !encodedInvitation.isNullOrBlank(),
        )
        val invitationUri = decodeInvitationArgument(requireNotNull(encodedInvitation))
        val explicitRoute =
            arguments
                .getString(ARGUMENT_EXPLICIT_ROUTE)
                ?.takeIf { it.isNotBlank() }
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val application = context.applicationContext as ArtemisApplication
        val runtime = application.quicSecurityRuntime

        var hostId = ByteArray(0)
        var expectedAlias: String? = null
        var ownsSecurityCleanup = false
        var pairingSessionId: String? = null
        var pairingSubscription: PairingSessionSubscription? = null
        var streamingHandle: StreamingSessionHandle? = null
        var primaryFailure: Throwable? = null

        try {
            val invitation = PairingInvitation.parse(invitationUri)
            val hostIdentity: ByteArray
            try {
                hostId = invitation.hostId
                hostIdentity = invitation.hostIdentity
            } finally {
                invitation.close()
            }
            try {
                expectedAlias = ClientCredentialManager.aliasFor(hostId, hostIdentity)
            } finally {
                Arrays.fill(hostIdentity, 0.toByte())
            }

            assertPristineClientSecurityState(
                context,
                hostId,
                requireNotNull(expectedAlias),
            )
            ownsSecurityCleanup = true

            val pairingSnapshot = runtime.openInvitation(invitationUri, explicitRoute)
            pairingSessionId = pairingSnapshot.sessionId
            assertTrue(
                "Pairing invitation has no route; supply explicit_route",
                pairingSnapshot.route != null || explicitRoute != null,
            )

            val pairingObserver = PairingTerminalObserver()
            pairingSubscription =
                runtime.subscribe(pairingSnapshot.sessionId, pairingObserver)
            val clientName = CLIENT_NAME.toByteArray(StandardCharsets.UTF_8)
            val startResult =
                try {
                    runtime.confirm(
                        pairingSnapshot.sessionId,
                        explicitRoute,
                        clientName,
                    )
                } finally {
                    Arrays.fill(clientName, 0.toByte())
                }
            assertEquals(
                "Production Pairing actor did not accept its start command",
                PairingSessionStartResult.STARTED,
                startResult,
            )
            val pairingResult = pairingObserver.awaitTerminal()
            assertTrue(
                "Production Pairing failed: ${pairingResult.safeDescription()}",
                pairingResult is PairingSessionUpdate.Succeeded,
            )
            assertFalse(
                "Fresh gate unexpectedly recovered an existing binding",
                (pairingResult as PairingSessionUpdate.Succeeded).recoveredExisting,
            )
            pairingSubscription.close()
            pairingSubscription = null

            val endpoint = runtime.getPairedHostEndpoint(hostId)
            assertNotNull("Pairing success did not persist a reconnect endpoint", endpoint)
            requireNotNull(endpoint)
            val persistedHostId = endpoint.hostId
            try {
                assertArrayEquals(
                    "Persisted endpoint changed the cryptographic Host ID",
                    hostId,
                    persistedHostId,
                )
            } finally {
                Arrays.fill(persistedHostId, 0.toByte())
            }
            HostSecurityStore(context).use { store ->
                assertNotNull(
                    "Pairing success did not persist a complete Host binding",
                    store.loadByHostId(hostId),
                )
                assertNotNull(
                    "Pairing success did not persist the endpoint transactionally",
                    store.loadEndpointByHostId(hostId),
                )
            }

            val streamingObserver = StreamingSmokeObserver()
            val requestHostId = endpoint.hostId
            val softwareVersion = SOFTWARE_VERSION.toByteArray(StandardCharsets.UTF_8)
            val streamingStart =
                try {
                    runtime.startStreamingSession(
                        StreamingSessionRequest(
                            requestHostId,
                            endpoint.routeHost,
                            endpoint.quicPort,
                            0,
                            softwareVersion,
                        ),
                        streamingObserver,
                    )
                } finally {
                    Arrays.fill(requestHostId, 0.toByte())
                    Arrays.fill(softwareVersion, 0.toByte())
                }
            assertTrue(
                "Production Streaming session did not start: " +
                    streamingStart.safeDescription(),
                streamingStart is StreamingSessionStartResult.Started,
            )
            streamingHandle =
                (streamingStart as StreamingSessionStartResult.Started).handle
            streamingObserver.awaitReady(hostId)

            val hostInfoCorrelation =
                streamingHandle.sendGetHostInfoRequest()
            assertNotNull(
                "READY session rejected the typed GET_HOST_INFO request",
                hostInfoCorrelation,
            )
            assertEquals(
                "First post-READY request did not use the canonical correlation",
                FIRST_POST_READY_CORRELATION_ID,
                hostInfoCorrelation,
            )
            val hostInfo =
                streamingObserver.awaitAuthenticatedHostInfo(
                    requireNotNull(hostInfoCorrelation),
                    hostId,
                )
            HostSecurityStore(context).use { store ->
                val updated =
                    requireNotNull(store.loadByHostId(hostId)) {
                        "GET_HOST_INFO removed the durable Host binding"
                    }
                assertEquals(
                    "GET_HOST_INFO authorization generation was not persisted",
                    hostInfo.authorizationGeneration,
                    updated.observedAuthorizationGeneration,
                )
                assertEquals(
                    "GET_HOST_INFO ACL was not persisted",
                    hostInfo.aclPermissionBits,
                    updated.observedAcl,
                )
                assertEquals(
                    "GET_HOST_INFO visibility was not persisted",
                    hostInfo.instanceVisibility,
                    updated.instanceVisibility,
                )
            }

            assertTrue(
                "Paired Principal lacks VIEW_DISPLAYS required by the smoke gate",
                hostInfo.aclPermissionBits and
                    HostSecurityBinding.ACL_PERMISSION_VIEW_DISPLAYS != 0L,
            )
            val displayCorrelation = streamingHandle.sendGetDisplayListRequest()
            assertNotNull(
                "READY session rejected the typed GET_DISPLAY_LIST request",
                displayCorrelation,
            )
            assertEquals(
                "GET_DISPLAY_LIST correlation was not monotonic",
                FIRST_POST_READY_CORRELATION_ID + 1L,
                displayCorrelation,
            )
            val displayCatalog =
                streamingObserver.awaitDisplayCatalog(requireNotNull(displayCorrelation))
            assertTrue(
                "Authenticated Host returned no selectable Displays",
                displayCatalog.displays.isNotEmpty(),
            )
        } catch (failure: Throwable) {
            primaryFailure = failure
            throw failure
        } finally {
            val cleanupFailures = ArrayList<Throwable>()

            /**
             * Retain every cleanup failure without skipping later security cleanup.
             */
            fun cleanup(action: () -> Unit) {
                try {
                    action()
                } catch (failure: Throwable) {
                    cleanupFailures += failure
                }
            }

            cleanup {
                streamingHandle?.close()
            }
            cleanup {
                pairingSubscription?.close()
            }
            cleanup {
                pairingSessionId?.let { sessionId ->
                    val dismissed = runtime.dismissResult(sessionId)
                    if (!dismissed) {
                        assertTrue(
                            "Pairing session survived cancellation during cleanup",
                            runtime.cancel(sessionId),
                        )
                    }
                    assertNull(
                        "Pairing session survived cleanup",
                        runtime.getSnapshot(sessionId),
                    )
                }
            }
            if (ownsSecurityCleanup && hostId.size == HOST_ID_BYTES && expectedAlias != null) {
                cleanup {
                    deleteOwnedClientSecurityState(
                        context,
                        hostId,
                        requireNotNull(expectedAlias),
                    )
                }
            }
            Arrays.fill(hostId, 0.toByte())

            if (cleanupFailures.isNotEmpty()) {
                val firstCleanupFailure = cleanupFailures.first()
                cleanupFailures.drop(1).forEach(firstCleanupFailure::addSuppressed)
                if (primaryFailure != null) {
                    primaryFailure.addSuppressed(firstCleanupFailure)
                } else {
                    throw firstCleanupFailure
                }
            }
        }
    }

    /**
     * Decode one bounded instrumentation argument without including it in failure text.
     *
     * @param encoded Standard base64 containing the canonical invitation URI.
     * @return Strict UTF-8 invitation text.
     */
    private fun decodeInvitationArgument(encoded: String): String {
        assertTrue(
            "invitation_b64 exceeds the canonical invitation bound",
            encoded.length <= MAXIMUM_BASE64_INVITATION_CHARACTERS,
        )
        val decoded =
            try {
                Base64.decode(encoded, Base64.NO_WRAP)
            } catch (failure: IllegalArgumentException) {
                throw AssertionError("invitation_b64 is not valid base64", failure)
            }
        try {
            assertTrue(
                "Decoded invitation exceeds the canonical invitation bound",
                decoded.size <= PairingInvitation.MAX_URI_SIZE,
            )
            return StandardCharsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(decoded))
                .toString()
        } catch (failure: Exception) {
            throw AssertionError("Decoded invitation is not canonical UTF-8", failure)
        } finally {
            Arrays.fill(decoded, 0.toByte())
        }
    }

    /**
     * Refuse to overwrite or later delete pre-existing app security state.
     *
     * @param context Target application context.
     * @param hostId Invitation Host ID.
     * @param expectedAlias Alias derived from the invitation Host ID and identity.
     */
    private fun assertPristineClientSecurityState(
        context: Context,
        hostId: ByteArray,
        expectedAlias: String,
    ) {
        HostSecurityStore(context).use { store ->
            assertNull(
                "Gate requires an unpaired Host ID in the debug application",
                store.loadByHostId(hostId),
            )
        }
        assertFalse(
            "Gate refuses to delete a pre-existing Android Keystore alias",
            androidKeyStore().containsAlias(expectedAlias),
        )
    }

    /**
     * Delete only state whose Host binding and alias were absent before this gate started.
     *
     * @param context Target application context.
     * @param hostId Exact test-owned Host ID.
     * @param expectedAlias Exact test-owned Android Keystore alias.
     */
    private fun deleteOwnedClientSecurityState(
        context: Context,
        hostId: ByteArray,
        expectedAlias: String,
    ) {
        var cleanupFailure: Throwable? = null
        try {
            HostSecurityStore(context).use { store ->
                val deleted = store.deleteBinding(hostId)
                if (deleted != null) {
                    assertEquals(
                        "Deleted binding referenced an unexpected Keystore alias",
                        expectedAlias,
                        deleted.keyAlias,
                    )
                }
            }
        } catch (failure: Throwable) {
            cleanupFailure = failure
        }

        try {
            val keyStore = androidKeyStore()
            if (keyStore.containsAlias(expectedAlias)) {
                keyStore.deleteEntry(expectedAlias)
            }
            assertFalse(
                "Test-owned Android Keystore alias survived cleanup",
                keyStore.containsAlias(expectedAlias),
            )
        } catch (failure: Throwable) {
            cleanupFailure = appendFailure(cleanupFailure, failure)
        }

        try {
            HostSecurityStore(context).use { store ->
                assertNull(
                    "Test-owned Host binding survived cleanup",
                    store.loadByHostId(hostId),
                )
                assertNull(
                    "Test-owned reconnect endpoint survived cleanup",
                    store.loadEndpointByHostId(hostId),
                )
            }
        } catch (failure: Throwable) {
            cleanupFailure = appendFailure(cleanupFailure, failure)
        }
        cleanupFailure?.let { throw it }
    }

    /**
     * Open the process Android Keystore.
     *
     * @return Loaded Keystore instance.
     */
    private fun androidKeyStore(): KeyStore =
        KeyStore.getInstance("AndroidKeyStore").apply {
            load(null)
        }

    /**
     * Preserve both failures when independent cleanup operations fail.
     *
     * @param primary Earlier failure, if any.
     * @param next Later failure.
     * @return Failure retaining both causes.
     */
    private fun appendFailure(
        primary: Throwable?,
        next: Throwable,
    ): Throwable =
        if (primary == null) {
            next
        } else {
            primary.apply {
                addSuppressed(next)
            }
        }

    /**
     * Await exactly one sanitized terminal Pairing update.
     */
    private class PairingTerminalObserver : PairingSessionListener {
        private val terminal = AtomicReference<PairingSessionUpdate?>()
        private val delivered = CountDownLatch(1)

        /**
         * Retain the first terminal update without throwing on the application callback thread.
         *
         * @param update Ordered runtime update.
         */
        override fun onUpdate(update: PairingSessionUpdate) {
            if (update is PairingSessionUpdate.Active) {
                return
            }
            if (terminal.compareAndSet(null, update)) {
                delivered.countDown()
            }
        }

        /**
         * Wait for Pairing completion.
         *
         * @return First terminal update.
         */
        fun awaitTerminal(): PairingSessionUpdate {
            assertTrue(
                "Timed out waiting for production Pairing completion",
                delivered.await(PAIRING_TIMEOUT_SECONDS, TimeUnit.SECONDS),
            )
            return requireNotNull(terminal.get()) {
                "Pairing terminal latch completed without an update"
            }
        }
    }

    /** Fragment-safe observer for READY, durable Host information, and the Display Catalog. */
    private class StreamingSmokeObserver : StreamingSessionListener {
        private val ready = CountDownLatch(1)
        private val hostInfoDelivered = CountDownLatch(1)
        private val displayCatalogDelivered = CountDownLatch(1)
        private val readySnapshot = AtomicReference<StreamingSessionSnapshot?>()
        private val hostInfoResponse = AtomicReference<HostInfoResponse?>()
        private val displayCatalog = AtomicReference<DisplayCatalogSnapshot?>()
        private val failure = AtomicReference<String?>()
        private val awaitingHostInfoRawTail = AtomicBoolean(false)
        private val awaitingDisplayCatalogRawTail = AtomicBoolean(false)
        private var nextControlOffset = STREAMING_ADMISSION_RESPONSE_BYTES.toLong()

        /**
         * Consume one sanitized runtime event without throwing on its callback thread.
         *
         * @param event Ordered Streaming event.
         */
        override fun onEvent(event: StreamingSessionEvent) {
            when (event) {
                is StreamingSessionEvent.StateChanged -> {
                    when (event.snapshot.state) {
                        StreamingSessionState.STARTING -> {
                            Unit
                        }

                        StreamingSessionState.READY -> {
                            if (readySnapshot.compareAndSet(null, event.snapshot)) {
                                ready.countDown()
                            }
                        }

                        StreamingSessionState.FAILED -> {
                            recordFailure(
                                "Streaming failed: ${event.snapshot.failure}",
                            )
                        }

                        StreamingSessionState.CLOSED -> {
                            if (hostInfoDelivered.count != 0L) {
                                recordFailure("Streaming closed before GET_HOST_INFO response")
                            }
                            if (displayCatalogDelivered.count != 0L) {
                                recordFailure("Streaming closed before GET_DISPLAY_LIST response")
                            }
                        }
                    }
                }

                is StreamingSessionEvent.HostInfoUpdated -> {
                    if (!hostInfoResponse.compareAndSet(null, event.response)) {
                        recordFailure("Streaming published duplicate GET_HOST_INFO updates")
                    } else {
                        awaitingHostInfoRawTail.set(true)
                    }
                }

                is StreamingSessionEvent.DisplayCatalogReceived -> {
                    if (!displayCatalog.compareAndSet(null, event.snapshot)) {
                        recordFailure("Streaming published duplicate GET_DISPLAY_LIST snapshots")
                    } else {
                        awaitingDisplayCatalogRawTail.set(true)
                    }
                }

                is StreamingSessionEvent.DisplayCatalogRequestFailed -> {
                    recordFailure(
                        "GET_DISPLAY_LIST correlation ${event.correlationId} " +
                            "failed with ${event.status}",
                    )
                }

                is StreamingSessionEvent.CursorUpdated,
                is StreamingSessionEvent.StartSessionSucceeded,
                is StreamingSessionEvent.StartSessionRequestFailed,
                is StreamingSessionEvent.SessionReadySucceeded,
                is StreamingSessionEvent.SessionReadyRequestFailed,
                is StreamingSessionEvent.SessionReplacementPrepared,
                is StreamingSessionEvent.SessionReplacementPrepareRequestFailed,
                is StreamingSessionEvent.SessionReplacementCommitted,
                is StreamingSessionEvent.SessionReplacementCommitRequestFailed,
                is StreamingSessionEvent.SessionReplacementCancelled,
                is StreamingSessionEvent.SessionReplacementCancelRequestFailed,
                is StreamingSessionEvent.SessionReplacementFailedLocally,
                is StreamingSessionEvent.SessionReplacementExpired,
                is StreamingSessionEvent.SessionReplacementInputReady,
                is StreamingSessionEvent.RequestIdrSucceeded,
                is StreamingSessionEvent.RequestIdrRequestFailed,
                is StreamingSessionEvent.VideoAccessUnit,
                is StreamingSessionEvent.AudioPcmBlock,
                -> {
                    recordFailure(
                        "Host unexpectedly completed a direct-session transaction " +
                            "during the screen-picker smoke gate",
                    )
                }

                is StreamingSessionEvent.HostPingRequest -> {
                    recordFailure("Host unexpectedly initiated PING during smoke gate")
                }

                is StreamingSessionEvent.ControlData -> {
                    acceptControlData(event)
                }
            }
        }

        /**
         * Wait for READY and verify its authenticated Host ID.
         *
         * @param expectedHostId Invitation Host ID.
         */
        fun awaitReady(expectedHostId: ByteArray) {
            assertTrue(
                "Timed out waiting for production Streaming READY",
                ready.await(STREAMING_TIMEOUT_SECONDS, TimeUnit.SECONDS),
            )
            failure.get()?.let { throw AssertionError(it) }
            val snapshot =
                requireNotNull(readySnapshot.get()) {
                    "Streaming READY latch completed without a snapshot"
                }
            val response =
                requireNotNull(snapshot.response) {
                    "Streaming READY did not retain its admission response"
                }
            val responseHostId = response.hostId
            try {
                assertArrayEquals(
                    "Streaming READY changed the authenticated Host ID",
                    expectedHostId,
                    responseHostId,
                )
            } finally {
                Arrays.fill(responseHostId, 0.toByte())
            }
        }

        /**
         * Await the typed response after durable persistence and the matching raw callback tail.
         *
         * @param expectedCorrelationId Correlation allocated by the production actor.
         * @param expectedHostId Invitation Host ID.
         * @return Strict authenticated Host information.
         */
        fun awaitAuthenticatedHostInfo(
            expectedCorrelationId: Long,
            expectedHostId: ByteArray,
        ): HostInfoResponse {
            assertTrue(
                "Timed out waiting for authenticated GET_HOST_INFO response",
                hostInfoDelivered.await(HOST_INFO_TIMEOUT_SECONDS, TimeUnit.SECONDS),
            )
            failure.get()?.let { throw AssertionError(it) }
            val response =
                requireNotNull(hostInfoResponse.get()) {
                    "GET_HOST_INFO latch completed without a typed response"
                }
            assertEquals(
                "GET_HOST_INFO response correlation mismatch",
                expectedCorrelationId,
                response.correlationId,
            )
            val responseHostId = response.hostId
            try {
                assertArrayEquals(
                    "GET_HOST_INFO changed the authenticated Host ID",
                    expectedHostId,
                    responseHostId,
                )
            } finally {
                Arrays.fill(responseHostId, 0.toByte())
            }
            return response
        }

        /**
         * Await the typed Display Catalog and its following raw Control callback tail.
         *
         * @param expectedCorrelationId Correlation allocated by the typed request boundary.
         * @return Strict immutable Display Catalog snapshot.
         */
        fun awaitDisplayCatalog(expectedCorrelationId: Long): DisplayCatalogSnapshot {
            assertTrue(
                "Timed out waiting for authenticated GET_DISPLAY_LIST response",
                displayCatalogDelivered.await(DISPLAY_CATALOG_TIMEOUT_SECONDS, TimeUnit.SECONDS),
            )
            failure.get()?.let { throw AssertionError(it) }
            val snapshot =
                requireNotNull(displayCatalog.get()) {
                    "GET_DISPLAY_LIST latch completed without a typed snapshot"
                }
            assertEquals(
                "GET_DISPLAY_LIST response correlation mismatch",
                expectedCorrelationId,
                snapshot.correlationId,
            )
            return snapshot
        }

        /**
         * Retain one contiguous fragment of the post-admission reverse Control stream.
         *
         * @param event Runtime-owned Control event.
         */
        private fun acceptControlData(event: StreamingSessionEvent.ControlData) {
            val data = event.copyData()
            try {
                synchronized(this) {
                    if (event.fin) {
                        recordFailure("Host sent unexpected Control FIN")
                        return
                    }
                    if (event.offset != nextControlOffset) {
                        recordFailure("Control response offset was not contiguous")
                        return
                    }
                    if (data.isEmpty() ||
                        data.size.toLong() > Long.MAX_VALUE - nextControlOffset
                    ) {
                        recordFailure("Control response fragment was invalid")
                        return
                    }
                    nextControlOffset += data.size
                    if (awaitingHostInfoRawTail.compareAndSet(true, false)) {
                        hostInfoDelivered.countDown()
                    }
                    if (awaitingDisplayCatalogRawTail.compareAndSet(true, false)) {
                        displayCatalogDelivered.countDown()
                    }
                }
            } finally {
                Arrays.fill(data, 0.toByte())
            }
        }

        /**
         * Publish one sanitized failure and release both waiters.
         *
         * @param description Failure text containing no invitation or route.
         */
        private fun recordFailure(description: String) {
            failure.compareAndSet(null, description)
            ready.countDown()
            hostInfoDelivered.countDown()
            displayCatalogDelivered.countDown()
        }
    }

    /**
     * Render one non-sensitive Pairing terminal category.
     *
     * @return Stable category without invitation material.
     */
    private fun PairingSessionUpdate.safeDescription(): String =
        when (this) {
            is PairingSessionUpdate.Active -> "active"
            is PairingSessionUpdate.Succeeded -> "succeeded"
            is PairingSessionUpdate.Failed -> "failed/$reason"
            PairingSessionUpdate.Missing -> "missing"
            PairingSessionUpdate.Cancelled -> "cancelled"
        }

    /**
     * Render one non-sensitive Streaming start category.
     *
     * @return Stable category without endpoint material.
     */
    private fun StreamingSessionStartResult.safeDescription(): String =
        when (this) {
            is StreamingSessionStartResult.Started -> "started"
            StreamingSessionStartResult.UnknownHost -> "unknown-host"
            StreamingSessionStartResult.AlreadyActive -> "already-active"
            StreamingSessionStartResult.AtCapacity -> "at-capacity"
            StreamingSessionStartResult.FailedToStart -> "failed-to-start"
        }

    private companion object {
        const val ARGUMENT_INVITATION_BASE64 = "invitation_b64"
        const val ARGUMENT_EXPLICIT_ROUTE = "explicit_route"
        const val CLIENT_NAME = "Artemis QUIC smoke"
        const val SOFTWARE_VERSION = "Artemis/instrumentation"
        const val HOST_ID_BYTES = 16
        const val STREAMING_ADMISSION_RESPONSE_BYTES = 122
        const val FIRST_POST_READY_CORRELATION_ID = 3L
        const val PAIRING_TIMEOUT_SECONDS = 20L
        const val STREAMING_TIMEOUT_SECONDS = 20L
        const val HOST_INFO_TIMEOUT_SECONDS = 10L
        const val DISPLAY_CATALOG_TIMEOUT_SECONDS = 10L
        const val MAXIMUM_BASE64_INVITATION_CHARACTERS =
            4 * ((PairingInvitation.MAX_URI_SIZE + 2) / 3)
    }
}
