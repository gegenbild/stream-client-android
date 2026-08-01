package com.limelight.nvstream.quic

import android.content.Context
import android.util.Base64
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.limelight.ArtemisApplication
import com.limelight.nvstream.jni.ProtocolV1Bridge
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
import java.nio.ByteOrder
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.util.Arrays
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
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
     * Verifies the final typed catalog page cannot make its following raw callback look like PING.
     */
    @Test
    fun appListRawTailFenceSeparatesFinalPageFromPing() {
        val observer = StreamingSmokeObserver()
        val page =
            AppListPage(
                3,
                listOf(
                    QuicApplication(
                        "desktop".toByteArray(),
                        "Desktop".toByteArray(),
                        null,
                    ),
                ),
                null,
            )
        observer.onEvent(
            StreamingSessionEvent.AppListPageReceived(
                TEST_HOST_ID,
                1,
                page,
            ),
        )
        assertEquals(page, observer.awaitAppListPage(3))

        val rawAppListFrame = ByteArray(CONTROL_ENVELOPE_BYTES) { 0x5a }
        observer.onEvent(
            StreamingSessionEvent.ControlData(
                TEST_HOST_ID,
                1,
                STREAMING_ADMISSION_RESPONSE_BYTES.toLong(),
                rawAppListFrame,
                false,
            ),
        )
        observer.awaitAppListRawTail(3)

        observer.armPing()
        val pingFrame =
            ByteBuffer
                .allocate(CONTROL_ENVELOPE_BYTES)
                .order(ByteOrder.BIG_ENDIAN)
                .putInt(CONTROL_MAGIC)
                .putShort(ProtocolV1Bridge.MESSAGE_PING.toShort())
                .putShort(RESPONSE_FLAG.toShort())
                .putInt(0)
                .putInt(STATUS_OK)
                .putLong(4)
                .array()
        observer.onEvent(
            StreamingSessionEvent.ControlData(
                TEST_HOST_ID,
                1,
                STREAMING_ADMISSION_RESPONSE_BYTES + rawAppListFrame.size.toLong(),
                pingFrame,
                false,
            ),
        )
        observer.awaitCanonicalPing(4)
    }

    /**
     * Pair, reconnect, persist authenticated Host information, then exchange an empty PING.
     *
     * <p>The test refuses to touch an existing binding or Keystore alias. When it starts from
     * pristine state, every binding and credential it may create is removed in `finally`, including
     * failure and timeout paths.
     */
    @Test
    fun productionRuntimePairsStreamsAndEchoesEmptyPing() {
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
                streamingHandle.sendControlRequest(
                    ProtocolV1Bridge.MESSAGE_GET_HOST_INFO,
                    ByteArray(0),
                )
            assertNotNull(
                "READY session rejected an empty GET_HOST_INFO request",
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
                "Paired Principal lacks VIEW_CATALOG required by the smoke gate",
                hostInfo.aclPermissionBits and
                    HostSecurityBinding.ACL_PERMISSION_VIEW_CATALOG != 0L,
            )
            val applications = LinkedHashMap<String, QuicApplication>()
            val observedCursors = ArrayList<ByteArray>()
            var previousApplicationId: ByteArray? = null
            var cursor: ByteArray? = null
            var nextCorrelation = FIRST_POST_READY_CORRELATION_ID + 1L
            var pageCount = 0
            try {
                do {
                    val appListCorrelation =
                        streamingHandle.sendGetAppListRequest(
                            cursor,
                            APP_LIST_PAGE_SIZE,
                        )
                    cursor?.let { Arrays.fill(it, 0.toByte()) }
                    cursor = null
                    assertNotNull(
                        "READY session rejected a strict GET_APP_LIST request",
                        appListCorrelation,
                    )
                    assertEquals(
                        "GET_APP_LIST correlation was not monotonic",
                        nextCorrelation,
                        appListCorrelation,
                    )
                    val page =
                        streamingObserver.awaitAppListPage(
                            requireNotNull(appListCorrelation),
                        )
                    streamingObserver.awaitAppListRawTail(page.correlationId)
                    pageCount += 1
                    assertTrue(
                        "GET_APP_LIST exceeded the smoke page limit",
                        pageCount <= MAXIMUM_APP_LIST_PAGES,
                    )
                    assertTrue(
                        "GET_APP_LIST exceeded the requested page size",
                        page.applications.size <= APP_LIST_PAGE_SIZE,
                    )
                    assertTrue(
                        "GET_APP_LIST exceeded the smoke application limit",
                        page.applications.size <=
                            MAXIMUM_APP_LIST_APPLICATIONS - applications.size,
                    )
                    for (application in page.applications) {
                        val applicationId =
                            application.applicationId.toByteArray(StandardCharsets.UTF_8)
                        val ordered =
                            previousApplicationId == null ||
                                compareUnsignedBytes(
                                    requireNotNull(previousApplicationId),
                                    applicationId,
                                ) < 0
                        previousApplicationId?.let { Arrays.fill(it, 0.toByte()) }
                        assertTrue(
                            "GET_APP_LIST application IDs were not globally ordered",
                            ordered,
                        )
                        previousApplicationId = applicationId
                        assertNull(
                            "GET_APP_LIST returned a duplicate application ID",
                            applications.put(application.applicationId, application),
                        )
                    }

                    val nextCursor = page.copyNextCursor()
                    if (nextCursor != null) {
                        assertTrue(
                            "GET_APP_LIST returned an empty non-final page",
                            page.applications.isNotEmpty(),
                        )
                        assertTrue(
                            "GET_APP_LIST repeated an opaque cursor",
                            observedCursors.none {
                                java.security.MessageDigest.isEqual(it, nextCursor)
                            },
                        )
                        observedCursors.add(nextCursor.clone())
                    }
                    cursor = nextCursor
                    nextCorrelation += 1L
                } while (cursor != null)
            } finally {
                cursor?.let { Arrays.fill(it, 0.toByte()) }
                previousApplicationId?.let { Arrays.fill(it, 0.toByte()) }
                for (observedCursor in observedCursors) {
                    Arrays.fill(observedCursor, 0.toByte())
                }
                observedCursors.clear()
            }
            val desktopApplications =
                applications.values.filter {
                    it.displayName == "Desktop"
                }
            assertEquals(
                "Complete visible catalog must contain exactly one configured Desktop",
                1,
                desktopApplications.size,
            )
            assertTrue(
                "Configured Desktop application ID was empty",
                desktopApplications.single().applicationId.isNotEmpty(),
            )

            streamingObserver.armPing()
            val pingCorrelation =
                streamingHandle.sendControlRequest(
                    ProtocolV1Bridge.MESSAGE_PING,
                    ByteArray(0),
                )
            assertNotNull("READY session rejected an empty PING request", pingCorrelation)
            assertEquals(
                "PING did not use the next monotonic post-READY correlation",
                nextCorrelation,
                pingCorrelation,
            )
            streamingObserver.awaitCanonicalPing(requireNotNull(pingCorrelation))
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

    /**
     * Fragment-safe READY, durable Host-information, and canonical PING-response observer.
     */
    private class StreamingSmokeObserver : StreamingSessionListener {
        private sealed class CatalogObservation {
            class Page(
                val page: AppListPage,
            ) : CatalogObservation()

            class Failed(
                val correlationId: Long,
                val status: ProtocolV1FailureStatus,
            ) : CatalogObservation()

            class Terminal(
                val description: String,
            ) : CatalogObservation()
        }

        private val ready = CountDownLatch(1)
        private val hostInfoDelivered = CountDownLatch(1)
        private val pingDelivered = CountDownLatch(1)
        private val readySnapshot = AtomicReference<StreamingSessionSnapshot?>()
        private val hostInfoResponse = AtomicReference<HostInfoResponse?>()
        private val failure = AtomicReference<String?>()
        private val awaitingHostInfoRawTail = AtomicBoolean(false)
        private val awaitingAppListRawTail = AtomicLong(NO_CORRELATION)
        private val pingArmed = AtomicBoolean(false)
        private val pingResponse = ByteArray(CONTROL_ENVELOPE_BYTES)
        private val catalogObservations =
            LinkedBlockingQueue<CatalogObservation>(MAXIMUM_APP_LIST_PAGES + 1)
        private val appListRawTails = LinkedBlockingQueue<Long>(MAXIMUM_APP_LIST_PAGES)
        private var pingResponseSize = 0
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
                            if (pingDelivered.count != 0L) {
                                recordFailure("Streaming closed before PING response")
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

                is StreamingSessionEvent.AppListPageReceived -> {
                    if (!awaitingAppListRawTail.compareAndSet(
                            NO_CORRELATION,
                            event.page.correlationId,
                        )
                    ) {
                        recordFailure("GET_APP_LIST typed pages overlapped their raw callback tails")
                    } else if (!catalogObservations.offer(CatalogObservation.Page(event.page))) {
                        recordFailure("GET_APP_LIST observer queue exceeded its page limit")
                    }
                }

                is StreamingSessionEvent.AppListRequestFailed -> {
                    if (!catalogObservations.offer(
                            CatalogObservation.Failed(
                                event.correlationId,
                                event.status,
                            ),
                        )
                    ) {
                        recordFailure("GET_APP_LIST observer queue exceeded its status limit")
                    }
                }

                is StreamingSessionEvent.DisplayCatalogReceived -> {
                    recordFailure(
                        "Host unexpectedly returned GET_DISPLAY_LIST during the application-catalog smoke gate",
                    )
                }

                is StreamingSessionEvent.DisplayCatalogRequestFailed -> {
                    recordFailure(
                        "Host unexpectedly failed GET_DISPLAY_LIST during the application-catalog smoke gate",
                    )
                }

                is StreamingSessionEvent.StartSessionSucceeded,
                is StreamingSessionEvent.StartSessionRequestFailed,
                is StreamingSessionEvent.SessionReadySucceeded,
                is StreamingSessionEvent.SessionReadyRequestFailed,
                is StreamingSessionEvent.RequestIdrSucceeded,
                is StreamingSessionEvent.RequestIdrRequestFailed,
                is StreamingSessionEvent.VideoAccessUnit,
                is StreamingSessionEvent.AudioPcmBlock,
                -> {
                    recordFailure(
                        "Host unexpectedly completed a direct-session transaction during the application-catalog smoke gate",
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
         * Await one exact typed catalog result without parsing or retaining the raw frame.
         *
         * @param expectedCorrelationId Correlation allocated by the typed request boundary.
         * @return Strict immutable successful page.
         */
        fun awaitAppListPage(expectedCorrelationId: Long): AppListPage {
            val observation =
                catalogObservations.poll(
                    APP_LIST_TIMEOUT_SECONDS,
                    TimeUnit.SECONDS,
                )
            failure.get()?.let { throw AssertionError(it) }
            return when (observation) {
                is CatalogObservation.Page -> {
                    assertEquals(
                        "GET_APP_LIST response correlation mismatch",
                        expectedCorrelationId,
                        observation.page.correlationId,
                    )
                    observation.page
                }

                is CatalogObservation.Failed -> {
                    throw AssertionError(
                        "GET_APP_LIST correlation ${observation.correlationId} " +
                            "failed with ${observation.status}",
                    )
                }

                is CatalogObservation.Terminal -> {
                    throw AssertionError(observation.description)
                }

                null -> {
                    throw AssertionError("Timed out waiting for typed GET_APP_LIST response")
                }
            }
        }

        /**
         * Await the raw Control callback tail published after one typed catalog page.
         *
         * <p>This ordering fence prevents the raw GET_APP_LIST frame from being mistaken for the
         * PING response when the final typed page wakes the instrumentation thread first.
         *
         * @param expectedCorrelationId Correlation of the typed page already consumed.
         */
        fun awaitAppListRawTail(expectedCorrelationId: Long) {
            val observedCorrelationId =
                appListRawTails.poll(
                    APP_LIST_TIMEOUT_SECONDS,
                    TimeUnit.SECONDS,
                )
            failure.get()?.let { throw AssertionError(it) }
            assertNotNull(
                "Timed out waiting for GET_APP_LIST raw callback tail",
                observedCorrelationId,
            )
            assertEquals(
                "GET_APP_LIST raw callback tail correlation mismatch",
                expectedCorrelationId,
                observedCorrelationId,
            )
        }

        /**
         * Permit the next Control bytes only after the test is ready to submit PING.
         */
        fun armPing() {
            assertTrue(
                "PING was already armed",
                pingArmed.compareAndSet(false, true),
            )
        }

        /**
         * Await and validate one exact empty PING success response.
         *
         * @param expectedCorrelationId Correlation allocated by the production actor.
         */
        fun awaitCanonicalPing(expectedCorrelationId: Long) {
            assertTrue(
                "Timed out waiting for canonical PING response",
                pingDelivered.await(PING_TIMEOUT_SECONDS, TimeUnit.SECONDS),
            )
            failure.get()?.let { throw AssertionError(it) }
            val response =
                synchronized(this) {
                    pingResponse.copyOf(pingResponseSize)
                }
            try {
                assertEquals(
                    "PING response was not exactly one empty Control envelope",
                    CONTROL_ENVELOPE_BYTES,
                    response.size,
                )
                val input = ByteBuffer.wrap(response).order(ByteOrder.BIG_ENDIAN)
                assertEquals("PING response magic was not canonical", CONTROL_MAGIC, input.int)
                assertEquals(
                    "PING response type mismatch",
                    ProtocolV1Bridge.MESSAGE_PING,
                    input.short.toInt() and 0xffff,
                )
                assertEquals(
                    "PING response flags were not canonical success flags",
                    RESPONSE_FLAG,
                    input.short.toInt() and 0xffff,
                )
                assertEquals("PING response unexpectedly carried a payload", 0, input.int)
                assertEquals("PING response status was not OK", STATUS_OK, input.int)
                assertEquals(
                    "PING response correlation mismatch",
                    expectedCorrelationId,
                    input.long,
                )
                assertFalse("PING response parser left trailing bytes", input.hasRemaining())
            } finally {
                Arrays.fill(response, 0.toByte())
            }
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
                    val appListCorrelation =
                        awaitingAppListRawTail.getAndSet(NO_CORRELATION)
                    if (appListCorrelation != NO_CORRELATION &&
                        !appListRawTails.offer(appListCorrelation)
                    ) {
                        recordFailure("GET_APP_LIST raw-tail queue exceeded its page limit")
                        return
                    }
                    if (pingArmed.get()) {
                        if (data.size > pingResponse.size - pingResponseSize) {
                            recordFailure("PING response exceeded one canonical envelope")
                            return
                        }
                        data.copyInto(
                            pingResponse,
                            pingResponseSize,
                            0,
                            data.size,
                        )
                        pingResponseSize += data.size
                        if (pingResponseSize == pingResponse.size) {
                            pingDelivered.countDown()
                        }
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
            catalogObservations.offer(CatalogObservation.Terminal(description))
            appListRawTails.offer(NO_CORRELATION)
            ready.countDown()
            hostInfoDelivered.countDown()
            pingDelivered.countDown()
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
        const val TEST_HOST_ID = "01020304-0506-0708-090a-0b0c0d0e0f10"
        const val HOST_ID_BYTES = 16
        const val CONTROL_MAGIC = 0x53514d31
        const val CONTROL_ENVELOPE_BYTES = 24
        const val STREAMING_ADMISSION_RESPONSE_BYTES = 122
        const val RESPONSE_FLAG = 0x0001
        const val STATUS_OK = 0
        const val NO_CORRELATION = 0L
        const val FIRST_POST_READY_CORRELATION_ID = 3L
        const val PAIRING_TIMEOUT_SECONDS = 20L
        const val STREAMING_TIMEOUT_SECONDS = 20L
        const val HOST_INFO_TIMEOUT_SECONDS = 10L
        const val APP_LIST_TIMEOUT_SECONDS = 10L
        const val PING_TIMEOUT_SECONDS = 10L
        const val APP_LIST_PAGE_SIZE = AppListPage.DEFAULT_MAXIMUM_ENTRIES
        const val MAXIMUM_APP_LIST_PAGES = 64
        const val MAXIMUM_APP_LIST_APPLICATIONS = 4_096
        const val MAXIMUM_BASE64_INVITATION_CHARACTERS =
            4 * ((PairingInvitation.MAX_URI_SIZE + 2) / 3)
    }
}
