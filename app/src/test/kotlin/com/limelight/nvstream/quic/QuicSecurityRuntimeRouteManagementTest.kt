package com.limelight.nvstream.quic

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** Exercises production runtime Route management without exposing the Host security store. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [31])
class QuicSecurityRuntimeRouteManagementTest {
    private lateinit var context: Context
    private lateinit var store: HostSecurityStore
    private lateinit var runtime: QuicSecurityRuntime
    private lateinit var binding: HostSecurityBinding

    /** Activate one complete Host before constructing the process runtime. */
    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        context.deleteDatabase(HostSecurityStore.DATABASE_NAME)
        store = HostSecurityStore(context)
        binding =
            HostSecurityBinding(
                HOST_ID,
                ByteArray(32) { (it + 0x20).toByte() },
                ByteArray(16) { (it + 0x50).toByte() },
                "route-management-test-alias",
                CredentialScheme.ECDSA_P256_SHA256,
                ByteArray(32) { (it + 0x70).toByte() },
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY,
                null,
            )
        store.activatePairing(
            binding,
            PairedHostEndpoint(HOST_ID, "lan.example", 47_989),
        )
        runtime = QuicSecurityRuntime.create(context)
    }

    /** Close both SQLite helpers and remove all durable test state. */
    @After
    fun tearDown() {
        runtime.close()
        store.close()
        context.deleteDatabase(HostSecurityStore.DATABASE_NAME)
    }

    /**
     * Verifies CRUD, ordering, disabled-only Host listing, and security-binding independence.
     */
    @Test
    fun runtimeManagesRoutesWithoutChangingHostIdentity() {
        val initialHosts = runtime.listPairedHosts()
        assertEquals(1, initialHosts.size)
        assertArrayEquals(HOST_ID, initialHosts.single().hostId)
        assertEquals("lan.example", initialHosts.single().routeHost)
        assertEquals(1, initialHosts.single().routeCount)
        assertEquals(1, initialHosts.single().enabledRouteCount)
        assertThrows(IllegalArgumentException::class.java) { runtime.listPairedHosts(0) }
        assertThrows(IllegalArgumentException::class.java) {
            runtime.listPairedHosts(HostSecurityStore.MAXIMUM_ENDPOINT_RESULTS + 1)
        }
        assertThrows(UnsupportedOperationException::class.java) {
            (initialHosts as MutableList).clear()
        }

        val initial = runtime.listPairedHostRoutes(HOST_ID).single()
        val ipv6 =
            runtime.addPairedHostRoute(
                HOST_ID,
                "[2001:0DB8::8]",
                62_000,
                enabled = true,
                label = "Public IPv6",
            )
        assertEquals(HostRouteSource.MANUAL, ipv6.source)
        assertEquals("2001:db8::8", ipv6.routeHost)
        val disabledLan =
            runtime.updatePairedHostRoute(
                HOST_ID,
                initial.routeId,
                initial.editRevision,
                "192.168.1.8",
                48_000,
                enabled = false,
                label = "Home LAN",
            )
        assertEquals(initial.routeId, disabledLan.routeId)
        assertEquals(HostRouteSource.MANUAL, disabledLan.source)
        assertEquals("Home LAN", disabledLan.label)

        val reordered =
            runtime.reorderPairedHostRoutes(
                HOST_ID,
                listOf(ipv6.routeId, initial.routeId),
            )
        assertEquals(listOf(ipv6.routeId, initial.routeId), reordered.map { it.routeId })
        assertEquals(listOf(0, 1), reordered.map { it.priority })
        assertTrue(
            runtime.deletePairedHostRoute(
                HOST_ID,
                initial.routeId,
                disabledLan.editRevision,
            ),
        )
        assertFalse(
            runtime.deletePairedHostRoute(
                HOST_ID,
                initial.routeId,
                disabledLan.editRevision,
            ),
        )

        runtime.setPairedHostRouteEnabled(
            HOST_ID,
            ipv6.routeId,
            ipv6.editRevision,
            enabled = false,
        )
        val disabledOnly = runtime.listPairedHosts().single()
        assertEquals(1, disabledOnly.routeCount)
        assertEquals(0, disabledOnly.enabledRouteCount)
        assertNull(disabledOnly.routeHost)
        assertNull(disabledOnly.quicPort)
        assertTrue(binding.contentEquals(store.loadByHostId(HOST_ID)))
    }

    /** Verifies caller-owned identity bytes and cross-Host Route IDs fail safely. */
    @Test
    fun runtimeDefensivelyIsolatesHostIdentityAndOwnership() {
        val supplied = HOST_ID.clone()
        val routes = runtime.listPairedHostRoutes(supplied)
        supplied.fill(0)

        assertArrayEquals(HOST_ID, routes.single().hostId)
        assertThrows(IllegalStateException::class.java) {
            runtime.updatePairedHostRoute(
                WRONG_HOST_ID,
                routes.single().routeId,
                routes.single().editRevision,
                "other.example",
                47_989,
                true,
                null,
            )
        }
        assertThrows(UnsupportedOperationException::class.java) {
            (routes as MutableList).clear()
        }
    }

    /**
     * Verifies runtime coordinate edits clear history and late READY from the old attempt is stale.
     */
    @Test
    fun runtimeCoordinateEditsRejectLateReadyHistory() {
        val original = runtime.listPairedHostRoutes(HOST_ID).single()
        store.recordRouteReady(
            HOST_ID,
            original.routeId,
            original.coordinateGeneration,
            original.routeHost,
            original.quicPort,
            100,
        )

        val presentationOnly =
            runtime.updatePairedHostRoute(
                HOST_ID,
                original.routeId,
                original.editRevision,
                "LAN.EXAMPLE",
                original.quicPort,
                enabled = false,
                label = "Renamed LAN",
            )
        assertEquals(100L, presentationOnly.lastReadyAtEpochMillis)
        assertEquals(1L, presentationOnly.readySequence)
        assertEquals(original.coordinateGeneration, presentationOnly.coordinateGeneration)
        assertEquals(original.editRevision + 1, presentationOnly.editRevision)
        assertEquals(HostRouteSource.PAIRING, presentationOnly.source)

        val moved =
            runtime.updatePairedHostRoute(
                HOST_ID,
                original.routeId,
                presentationOnly.editRevision,
                "new-lan.example",
                original.quicPort,
                enabled = true,
                label = presentationOnly.label,
            )
        assertNull(moved.lastReadyAtEpochMillis)
        assertNull(moved.readySequence)
        assertEquals(original.coordinateGeneration + 1, moved.coordinateGeneration)
        assertEquals(HostRouteSource.MANUAL, moved.source)
        val returnedToOriginal =
            runtime.updatePairedHostRoute(
                HOST_ID,
                moved.routeId,
                moved.editRevision,
                original.routeHost,
                original.quicPort,
                enabled = true,
                label = moved.label,
            )
        assertEquals(original.coordinateGeneration + 2, returnedToOriginal.coordinateGeneration)
        val lateReady =
            store.recordRouteReady(
                HOST_ID,
                original.routeId,
                original.coordinateGeneration,
                original.routeHost,
                original.quicPort,
                200,
            )
        assertNull(lateReady.lastReadyAtEpochMillis)
        assertNull(runtime.listPairedHostRoutes(HOST_ID).single().lastReadyAtEpochMillis)

        val currentReady =
            store.recordRouteReady(
                HOST_ID,
                returnedToOriginal.routeId,
                returnedToOriginal.coordinateGeneration,
                returnedToOriginal.routeHost,
                returnedToOriginal.quicPort,
                300,
            )
        assertEquals(300L, currentReady.lastReadyAtEpochMillis)
        assertEquals(1L, currentReady.readySequence)
        assertEquals(returnedToOriginal.editRevision, currentReady.editRevision)
        assertEquals(returnedToOriginal.coordinateGeneration, currentReady.coordinateGeneration)
        val movedPort =
            runtime.updatePairedHostRoute(
                HOST_ID,
                returnedToOriginal.routeId,
                returnedToOriginal.editRevision,
                returnedToOriginal.routeHost,
                48_000,
                returnedToOriginal.enabled,
                returnedToOriginal.label,
            )
        assertNull(movedPort.lastReadyAtEpochMillis)
    }

    /** Verifies runtime exposes stale revisions and column status CAS without field overwrites. */
    @Test
    fun runtimeRouteRevisionRejectsStaleWindowAndPreservesConcurrentFields() {
        val original = runtime.listPairedHostRoutes(HOST_ID).single()
        val relabeled =
            runtime.updatePairedHostRoute(
                HOST_ID,
                original.routeId,
                original.editRevision,
                original.routeHost,
                original.quicPort,
                enabled = true,
                label = "Other window",
            )
        assertEquals(original.editRevision + 1, relabeled.editRevision)

        assertThrows(HostSecurityStore.StaleRouteRevisionException::class.java) {
            runtime.setPairedHostRouteEnabled(
                HOST_ID,
                original.routeId,
                original.editRevision,
                enabled = false,
            )
        }
        assertThrows(HostSecurityStore.StaleRouteRevisionException::class.java) {
            runtime.deletePairedHostRoute(
                HOST_ID,
                original.routeId,
                original.editRevision,
            )
        }

        val disabled =
            runtime.setPairedHostRouteEnabled(
                HOST_ID,
                relabeled.routeId,
                relabeled.editRevision,
                enabled = false,
            )
        assertFalse(disabled.enabled)
        assertEquals("Other window", disabled.label)
        assertEquals(original.routeHost, disabled.routeHost)
        assertEquals(relabeled.editRevision + 1, disabled.editRevision)
        assertEquals(original.coordinateGeneration, disabled.coordinateGeneration)
    }

    /** Verifies Route and Host directory operations reject use after process-owner close. */
    @Test
    fun closedRuntimeRejectsRouteManagement() {
        runtime.close()

        assertThrows(IllegalStateException::class.java) { runtime.listPairedHosts() }
        assertThrows(IllegalStateException::class.java) {
            runtime.listPairedHostRoutes(HOST_ID)
        }
        assertThrows(IllegalStateException::class.java) {
            runtime.addPairedHostRoute(HOST_ID, "host.example", 47_989, true, null)
        }
    }

    private companion object {
        val HOST_ID = ByteArray(16) { (it + 1).toByte() }
        val WRONG_HOST_ID = HOST_ID.clone().also { it[0] = 99 }
    }
}
