package com.limelight

import com.limelight.nvstream.quic.HostRouteLocatorKind
import com.limelight.nvstream.quic.HostRouteSource
import com.limelight.nvstream.quic.HostSecurityStore
import com.limelight.nvstream.quic.PairedHostRoute
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** Exercises Route form validation, ownership, CRUD, ordering, and lifecycle serialization. */
class PairedHostRoutesControllerTest {
    /** Verifies refresh publishes an authoritative priority order with complete Route metadata. */
    @Test
    fun refreshPublishesCompletePriorityOrderedRoutes() {
        val gateway = RecordingGateway()
        gateway.routes +=
            route(2, "2001:db8::2", priority = 1, label = "Public", lastReadyAt = 42)
        gateway.routes += route(1, "192.168.1.2", priority = 0, label = "LAN")
        val models = mutableListOf<PairedHostRoutesModel>()
        val controller = PairedHostRoutesController(HOST_ID_TEXT, gateway, models::add)

        assertTrue(controller.refresh())

        val published = models.single()
        assertFalse(published.loadFailed)
        assertEquals(listOf(1L, 2L), published.routes.map(PairedHostRouteModel::routeId))
        assertEquals(HostRouteLocatorKind.IPV6, published.routes[1].locatorKind)
        assertEquals(42L, published.routes[1].lastReadyAtEpochMillis)
        assertTrue(published.canAddRoute)
    }

    /** Verifies DNS, LAN IPv4, and public IPv6 input use the canonical domain parser. */
    @Test
    fun addCanonicalizesEverySupportedRouteFamily() {
        val gateway = RecordingGateway()
        val controller = PairedHostRoutesController(HOST_ID_TEXT, gateway) {}

        val dns = controller.addRoute(draft(" BÜCHER.Example ", "47989", " DNS "))
        val lan = controller.addRoute(draft("192.168.1.9", "48000", "LAN"))
        val ipv6 = controller.addRoute(draft("[2001:0DB8:0:0:0:0:0:9]", "62000", "IPv6"))

        assertTrue(dns is PairedHostRouteEditResult.Succeeded)
        assertTrue(lan is PairedHostRouteEditResult.Succeeded)
        assertTrue(ipv6 is PairedHostRouteEditResult.Succeeded)
        assertEquals(
            listOf("xn--bcher-kva.example", "192.168.1.9", "2001:db8::9"),
            gateway.routes.map(PairedHostRoute::routeHost),
        )
        assertEquals(listOf("DNS", "LAN", "IPv6"), gateway.routes.map(PairedHostRoute::label))
        assertEquals(listOf(47_989, 48_000, 62_000), gateway.routes.map(PairedHostRoute::quicPort))
    }

    /** Verifies Add never silently discards mutable fields for an existing exact Route. */
    @Test
    fun duplicateAddDirectsUserToExistingRouteWithoutPersistence() {
        val gateway = RecordingGateway()
        gateway.routes +=
            route(
                1,
                "host.example",
                priority = 0,
                label = "Existing",
                enabled = false,
            )
        val controller = PairedHostRoutesController(HOST_ID_TEXT, gateway) {}
        controller.refresh()

        val result = controller.addRoute(draft("HOST.EXAMPLE", "47989", "Replacement"))

        assertEquals(
            PairedHostRouteOperationError.DUPLICATE_ROUTE,
            (result as PairedHostRouteEditResult.Failed).error,
        )
        assertEquals(PairedHostRouteOperationError.DUPLICATE_ROUTE, controller.model.operationError)
        assertEquals(0, gateway.addCalls)
        assertEquals("Existing", gateway.routes.single().label)
        assertFalse(gateway.routes.single().enabled)
    }

    /** Verifies all malformed user fields are reported together without persistence work. */
    @Test
    fun invalidDraftReportsEveryFieldWithoutCallingGateway() {
        val gateway = RecordingGateway()
        val controller = PairedHostRoutesController(HOST_ID_TEXT, gateway) {}

        val result =
            controller.addRoute(
                PairedHostRouteDraft(
                    address = "fe80::1",
                    port = "70000",
                    label = "bad\nlabel",
                    enabled = true,
                ),
            )

        assertEquals(
            setOf(
                PairedHostRouteField.ADDRESS,
                PairedHostRouteField.PORT,
                PairedHostRouteField.LABEL,
            ),
            (result as PairedHostRouteEditResult.Invalid).fields,
        )
        assertEquals(0, gateway.addCalls)
    }

    /** Verifies editing connection fields retains the exact Route ID and owning Host identity. */
    @Test
    fun updateRetainsStableRouteAndHostIdentity() {
        val gateway = RecordingGateway()
        gateway.routes += route(7, "old.example", priority = 0, label = "Old")
        val controller = PairedHostRoutesController(HOST_ID_TEXT, gateway) {}
        controller.refresh()

        val result =
            controller.updateRoute(
                7,
                PairedHostRouteDraft("new.example", "49000", "New", enabled = false),
            )

        assertEquals(7, (result as PairedHostRouteEditResult.Succeeded).routeId)
        val updated = controller.model.routes.single()
        assertEquals(7, updated.routeId)
        assertEquals("new.example", updated.address)
        assertEquals(49_000, updated.port)
        assertEquals("New", updated.label)
        assertFalse(updated.enabled)
        assertEquals(HostRouteSource.MANUAL, updated.source)
        assertTrue(controller.setRouteEnabled(7, enabled = false))
        assertEquals(1, gateway.updateCalls)
        assertEquals(0, gateway.setEnabledCalls)
    }

    /** Verifies presentation edits retain READY while address or port edits clear it. */
    @Test
    fun updatePublishesCoordinateBoundReadyHistory() {
        val gateway = RecordingGateway()
        gateway.routes +=
            route(7, "old.example", priority = 0, label = "Old", lastReadyAt = 100)
        gateway.routes +=
            route(8, "port.example", priority = 1, label = "Port", lastReadyAt = 200)
        val controller = PairedHostRoutesController(HOST_ID_TEXT, gateway) {}
        controller.refresh()

        val relabeled =
            controller.updateRoute(
                7,
                PairedHostRouteDraft("OLD.EXAMPLE", "47989", "Renamed", enabled = false),
            )
        assertTrue(relabeled is PairedHostRouteEditResult.Succeeded)
        assertEquals(
            100L,
            controller.model.routes
                .first()
                .lastReadyAtEpochMillis,
        )
        assertEquals(
            HostRouteSource.PAIRING,
            controller.model.routes
                .first()
                .source,
        )

        val movedAddress =
            controller.updateRoute(
                7,
                PairedHostRouteDraft("new.example", "47989", "Renamed", enabled = false),
            )
        val movedPort =
            controller.updateRoute(
                8,
                PairedHostRouteDraft("port.example", "48000", "Port", enabled = true),
            )

        assertTrue(movedAddress is PairedHostRouteEditResult.Succeeded)
        assertTrue(movedPort is PairedHostRouteEditResult.Succeeded)
        assertEquals(listOf(null, null), controller.model.routes.map { it.lastReadyAtEpochMillis })
        assertEquals(
            listOf(HostRouteSource.MANUAL, HostRouteSource.MANUAL),
            controller.model.routes.map { it.source },
        )
    }

    /** Verifies enable failures preserve the immutable row and publish an actionable error. */
    @Test
    fun enableFailurePreservesRouteSnapshot() {
        val gateway = RecordingGateway()
        gateway.routes += route(1, "host.example", priority = 0, enabled = true)
        val controller = PairedHostRoutesController(HOST_ID_TEXT, gateway) {}
        controller.refresh()
        gateway.failUpdates = true

        assertFalse(controller.setRouteEnabled(1, enabled = false))

        assertTrue(
            controller.model.routes
                .single()
                .enabled,
        )
        assertEquals(
            PairedHostRouteOperationError.STATUS_FAILED,
            controller.model.operationError,
        )
    }

    /** Verifies one-position movement persists the complete Route Set and respects boundaries. */
    @Test
    fun movePersistsCompleteOrderAndRejectsBoundaryMoves() {
        val gateway = RecordingGateway()
        gateway.routes += route(1, "one.example", priority = 0)
        gateway.routes += route(2, "two.example", priority = 1)
        gateway.routes += route(3, "three.example", priority = 2)
        val controller = PairedHostRoutesController(HOST_ID_TEXT, gateway) {}
        controller.refresh()

        assertTrue(controller.moveRoute(3, PairedHostRouteMove.UP))
        assertEquals(listOf(1L, 3L, 2L), gateway.lastReorder)
        assertEquals(listOf(1L, 3L, 2L), controller.model.routes.map { it.routeId })
        assertFalse(controller.moveRoute(1, PairedHostRouteMove.UP))
        assertEquals(1, gateway.reorderCalls)
    }

    /** Verifies delete removes only one stable Route and compacts presentation priority. */
    @Test
    fun deleteCompactsLocalPriorityWithoutChangingOtherRoutes() {
        val gateway = RecordingGateway()
        gateway.routes += route(1, "one.example", priority = 0)
        gateway.routes += route(2, "two.example", priority = 1)
        gateway.routes += route(3, "three.example", priority = 2)
        val controller = PairedHostRoutesController(HOST_ID_TEXT, gateway) {}
        controller.refresh()

        assertTrue(controller.deleteRoute(2))

        assertEquals(listOf(1L, 3L), controller.model.routes.map { it.routeId })
        assertEquals(listOf(0, 1), controller.model.routes.map { it.priority })
    }

    /** Verifies a Route returned for another Host fails closed and never reaches the model. */
    @Test
    fun crossHostRouteResponseFailsClosed() {
        val gateway = RecordingGateway()
        gateway.returnWrongOwner = true
        val controller = PairedHostRoutesController(HOST_ID_TEXT, gateway) {}

        val result = controller.addRoute(draft("host.example", "47989", ""))

        assertEquals(
            PairedHostRouteOperationError.SAVE_FAILED,
            (result as PairedHostRouteEditResult.Failed).error,
        )
        assertTrue(controller.model.routes.isEmpty())
    }

    /** Verifies the authoritative fixed Route bound maps to a stable UI result. */
    @Test
    fun fullRouteSetMapsStoreRejectionToLimitError() {
        val gateway = RecordingGateway()
        repeat(HostSecurityStore.MAXIMUM_ROUTES_PER_HOST) { index ->
            gateway.routes += route(index + 1L, "host$index.example", priority = index)
        }
        gateway.failAdds = true
        val controller = PairedHostRoutesController(HOST_ID_TEXT, gateway) {}
        controller.refresh()

        val result = controller.addRoute(draft("extra.example", "47989", "Extra"))

        assertEquals(
            PairedHostRouteOperationError.ROUTE_LIMIT_REACHED,
            (result as PairedHostRouteEditResult.Failed).error,
        )
        assertFalse(controller.model.canAddRoute)
    }

    /** Verifies close is idempotent and permanently rejects subsequent store operations. */
    @Test
    fun closeRejectsEverySubsequentOperation() {
        val gateway = RecordingGateway()
        val controller = PairedHostRoutesController(HOST_ID_TEXT, gateway) {}

        controller.close()
        controller.close()

        assertFalse(controller.refresh())
        assertFalse(controller.deleteRoute(1))
        assertEquals(0, gateway.loadCalls)
        assertEquals(0, gateway.deleteCalls)
    }

    /** Verifies load failure is retained until the user dismisses its actionable banner. */
    @Test
    fun loadFailurePublishesAndClearsStableError() {
        val gateway = RecordingGateway()
        gateway.failLoads = true
        val models = mutableListOf<PairedHostRoutesModel>()
        val controller = PairedHostRoutesController(HOST_ID_TEXT, gateway, models::add)

        assertFalse(controller.refresh())
        assertTrue(controller.model.loadFailed)
        assertEquals(PairedHostRouteOperationError.LOAD_FAILED, controller.model.operationError)

        controller.clearOperationError()
        assertEquals(null, controller.model.operationError)
        assertEquals(2, models.size)
    }

    /** Verifies stale row actions never cross the gateway ownership boundary. */
    @Test
    fun staleRouteActionsFailWithoutPersistenceCalls() {
        val gateway = RecordingGateway()
        val controller = PairedHostRoutesController(HOST_ID_TEXT, gateway) {}
        controller.refresh()

        val update = controller.updateRoute(99, draft("host.example", "47989", ""))

        assertEquals(
            PairedHostRouteOperationError.STALE_ROUTE,
            (update as PairedHostRouteEditResult.Failed).error,
        )
        assertFalse(controller.setRouteEnabled(99, false))
        assertFalse(controller.moveRoute(99, PairedHostRouteMove.DOWN))
        assertFalse(controller.deleteRoute(99))
        assertEquals(0, gateway.updateCalls)
        assertEquals(0, gateway.setEnabledCalls)
        assertEquals(0, gateway.reorderCalls)
        assertEquals(0, gateway.deleteCalls)
    }

    /** Verifies a stale full edit reloads the authoritative row and reports a typed conflict. */
    @Test
    fun staleFullEditReloadsAuthoritativeSnapshot() {
        val gateway = RecordingGateway()
        gateway.routes += route(1, "host.example", priority = 0, label = "Original")
        val controller = PairedHostRoutesController(HOST_ID_TEXT, gateway) {}
        controller.refresh()
        gateway.concurrentLabelEdit(1, "Other window")

        val result =
            controller.updateRoute(
                1,
                PairedHostRouteDraft(
                    address = "stale.example",
                    port = "48000",
                    label = "Stale overwrite",
                    enabled = false,
                ),
            )

        assertEquals(
            PairedHostRouteOperationError.STALE_ROUTE,
            (result as PairedHostRouteEditResult.Failed).error,
        )
        val authoritative = controller.model.routes.single()
        assertEquals("host.example", authoritative.address)
        assertEquals("Other window", authoritative.label)
        assertTrue(authoritative.enabled)
        assertEquals(2L, authoritative.editRevision)
        assertEquals(PairedHostRouteOperationError.STALE_ROUTE, controller.model.operationError)
        assertEquals(2, gateway.loadCalls)
        assertEquals(1, gateway.updateCalls)
    }

    /** Verifies two windows cannot use a stale status snapshot to overwrite newer Route fields. */
    @Test
    fun columnStatusCasPreservesConcurrentFullEdit() {
        val gateway = RecordingGateway()
        gateway.routes += route(1, "host.example", priority = 0, label = "Original")
        val firstWindow = PairedHostRoutesController(HOST_ID_TEXT, gateway) {}
        val secondWindow = PairedHostRoutesController(HOST_ID_TEXT, gateway) {}
        firstWindow.refresh()
        secondWindow.refresh()

        val edit =
            secondWindow.updateRoute(
                1,
                PairedHostRouteDraft(
                    address = "new.example",
                    port = "49000",
                    label = "Second window",
                    enabled = true,
                ),
            )
        assertTrue(edit is PairedHostRouteEditResult.Succeeded)

        assertFalse(firstWindow.setRouteEnabled(1, enabled = false))
        val reloaded = firstWindow.model.routes.single()
        assertEquals("new.example", reloaded.address)
        assertEquals(49_000, reloaded.port)
        assertEquals("Second window", reloaded.label)
        assertTrue(reloaded.enabled)
        assertEquals(2L, reloaded.editRevision)
        assertEquals(PairedHostRouteOperationError.STALE_ROUTE, firstWindow.model.operationError)

        assertTrue(firstWindow.setRouteEnabled(1, enabled = false))
        val disabled = firstWindow.model.routes.single()
        assertEquals("new.example", disabled.address)
        assertEquals(49_000, disabled.port)
        assertEquals("Second window", disabled.label)
        assertFalse(disabled.enabled)
        assertEquals(3L, disabled.editRevision)
        assertEquals(null, firstWindow.model.operationError)
        assertEquals(2, gateway.setEnabledCalls)
    }

    /** Verifies stale delete compare-and-set reloads rather than removing a concurrently edited row. */
    @Test
    fun staleDeleteReloadsAuthoritativeSnapshot() {
        val gateway = RecordingGateway()
        gateway.routes += route(1, "host.example", priority = 0, label = "Original")
        val controller = PairedHostRoutesController(HOST_ID_TEXT, gateway) {}
        controller.refresh()
        gateway.concurrentLabelEdit(1, "Still here")

        assertFalse(controller.deleteRoute(1))

        val authoritative = controller.model.routes.single()
        assertEquals("Still here", authoritative.label)
        assertEquals(2L, authoritative.editRevision)
        assertEquals(PairedHostRouteOperationError.STALE_ROUTE, controller.model.operationError)
        assertEquals(1, gateway.deleteCalls)
        assertEquals(2, gateway.loadCalls)
    }

    /** Verifies authoritative save, reorder, and delete failures keep the previous Route Set. */
    @Test
    fun mutationFailuresPreservePreviousRouteSet() {
        val gateway = RecordingGateway()
        gateway.routes += route(1, "one.example", priority = 0)
        gateway.routes += route(2, "two.example", priority = 1)
        val controller = PairedHostRoutesController(HOST_ID_TEXT, gateway) {}
        controller.refresh()
        gateway.failAdds = true

        val add = controller.addRoute(draft("three.example", "47989", ""))
        assertEquals(
            PairedHostRouteOperationError.SAVE_FAILED,
            (add as PairedHostRouteEditResult.Failed).error,
        )
        gateway.failReorders = true
        assertFalse(controller.moveRoute(2, PairedHostRouteMove.UP))
        assertEquals(PairedHostRouteOperationError.REORDER_FAILED, controller.model.operationError)
        gateway.failDeletes = true
        assertFalse(controller.deleteRoute(1))
        assertEquals(PairedHostRouteOperationError.DELETE_FAILED, controller.model.operationError)
        assertEquals(listOf(1L, 2L), controller.model.routes.map { it.routeId })
    }

    /** Verifies only canonical lowercase Host UUID spelling can construct the controller. */
    @Test
    fun constructorRejectsNonCanonicalHostIdentityText() {
        assertThrows(IllegalArgumentException::class.java) {
            PairedHostRoutesController(
                "A0112233-4455-6677-0123-456701234567",
                RecordingGateway(),
            ) {}
        }
    }

    private class RecordingGateway : PairedHostRoutesGateway {
        val routes = mutableListOf<PairedHostRoute>()
        var loadCalls = 0
        var addCalls = 0
        var reorderCalls = 0
        var deleteCalls = 0
        var failAdds = false
        var failLoads = false
        var failUpdates = false
        var failReorders = false
        var failDeletes = false
        var updateCalls = 0
        var setEnabledCalls = 0
        var returnWrongOwner = false
        var lastReorder = emptyList<Long>()
        private var nextRouteId = 100L

        fun concurrentLabelEdit(
            routeId: Long,
            label: String,
        ) {
            val index = routes.indexOfFirst { it.routeId == routeId }
            check(index >= 0)
            val old = routes[index]
            routes[index] =
                PairedHostRoute(
                    HOST_ID,
                    old.routeId,
                    old.routeHost,
                    old.quicPort,
                    old.enabled,
                    old.priority,
                    label,
                    old.source,
                    old.lastReadyAtEpochMillis,
                    old.readySequence,
                    old.coordinateGeneration,
                    old.editRevision + 1,
                )
        }

        override fun loadRoutes(hostId: ByteArray): List<PairedHostRoute> {
            requireHost(hostId)
            loadCalls++
            if (failLoads) {
                throw IllegalStateException("rejected")
            }
            return routes.toList()
        }

        override fun addRoute(
            hostId: ByteArray,
            address: String,
            port: Int,
            enabled: Boolean,
            label: String?,
        ): PairedHostRoute {
            requireHost(hostId)
            addCalls++
            if (failAdds) {
                throw IllegalStateException("rejected")
            }
            val owner = if (returnWrongOwner) WRONG_HOST_ID else HOST_ID
            return PairedHostRoute(
                owner,
                nextRouteId++,
                address,
                port,
                enabled,
                routes.size,
                label,
                HostRouteSource.MANUAL,
                null,
            ).also(routes::add)
        }

        override fun updateRoute(
            hostId: ByteArray,
            routeId: Long,
            expectedEditRevision: Long,
            address: String,
            port: Int,
            enabled: Boolean,
            label: String?,
        ): PairedHostRoute {
            requireHost(hostId)
            updateCalls++
            if (failUpdates) {
                throw IllegalStateException("rejected")
            }
            val index = routes.indexOfFirst { it.routeId == routeId }
            check(index >= 0)
            val old = routes[index]
            if (old.editRevision != expectedEditRevision) {
                throw HostSecurityStore.StaleRouteRevisionException()
            }
            val coordinatesChanged = old.routeHost != address || old.quicPort != port
            val changed =
                coordinatesChanged || old.enabled != enabled || old.label != label
            return PairedHostRoute(
                HOST_ID,
                routeId,
                address,
                port,
                enabled,
                old.priority,
                label,
                if (coordinatesChanged) HostRouteSource.MANUAL else old.source,
                if (coordinatesChanged) null else old.lastReadyAtEpochMillis,
                if (coordinatesChanged) null else old.readySequence,
                if (coordinatesChanged) old.coordinateGeneration + 1 else old.coordinateGeneration,
                if (changed) old.editRevision + 1 else old.editRevision,
            ).also { routes[index] = it }
        }

        override fun setRouteEnabled(
            hostId: ByteArray,
            routeId: Long,
            expectedEditRevision: Long,
            enabled: Boolean,
        ): PairedHostRoute {
            requireHost(hostId)
            setEnabledCalls++
            if (failUpdates) {
                throw IllegalStateException("rejected")
            }
            val index = routes.indexOfFirst { it.routeId == routeId }
            check(index >= 0)
            val old = routes[index]
            if (old.editRevision != expectedEditRevision) {
                throw HostSecurityStore.StaleRouteRevisionException()
            }
            return PairedHostRoute(
                HOST_ID,
                old.routeId,
                old.routeHost,
                old.quicPort,
                enabled,
                old.priority,
                old.label,
                old.source,
                old.lastReadyAtEpochMillis,
                old.readySequence,
                old.coordinateGeneration,
                if (old.enabled == enabled) old.editRevision else old.editRevision + 1,
            ).also { routes[index] = it }
        }

        override fun reorderRoutes(
            hostId: ByteArray,
            orderedRouteIds: List<Long>,
        ): List<PairedHostRoute> {
            requireHost(hostId)
            reorderCalls++
            if (failReorders) {
                throw IllegalStateException("rejected")
            }
            lastReorder = orderedRouteIds.toList()
            val byId = routes.associateBy(PairedHostRoute::routeId)
            val reordered =
                orderedRouteIds.mapIndexed { priority, routeId ->
                    val old = checkNotNull(byId[routeId])
                    PairedHostRoute(
                        HOST_ID,
                        old.routeId,
                        old.routeHost,
                        old.quicPort,
                        old.enabled,
                        priority,
                        old.label,
                        old.source,
                        old.lastReadyAtEpochMillis,
                        old.readySequence,
                        old.coordinateGeneration,
                        old.editRevision,
                    )
                }
            routes.clear()
            routes.addAll(reordered)
            return routes.toList()
        }

        override fun deleteRoute(
            hostId: ByteArray,
            routeId: Long,
            expectedEditRevision: Long,
        ): Boolean {
            requireHost(hostId)
            deleteCalls++
            if (failDeletes) {
                throw IllegalStateException("rejected")
            }
            val current = routes.firstOrNull { it.routeId == routeId } ?: return false
            if (current.editRevision != expectedEditRevision) {
                throw HostSecurityStore.StaleRouteRevisionException()
            }
            return routes.remove(current)
        }

        private fun requireHost(hostId: ByteArray) {
            require(hostId.contentEquals(HOST_ID))
        }
    }

    private companion object {
        val HOST_ID =
            byteArrayOf(
                0x00,
                0x11,
                0x22,
                0x33,
                0x44,
                0x55,
                0x66,
                0x77,
                0x01,
                0x23,
                0x45,
                0x67,
                0x01,
                0x23,
                0x45,
                0x67,
            )
        val WRONG_HOST_ID = HOST_ID.clone().also { it[0] = 1 }
        const val HOST_ID_TEXT = "00112233-4455-6677-0123-456701234567"

        fun route(
            id: Long,
            address: String,
            priority: Int,
            label: String? = null,
            enabled: Boolean = true,
            lastReadyAt: Long? = null,
        ): PairedHostRoute =
            PairedHostRoute(
                HOST_ID,
                id,
                address,
                47_989,
                enabled,
                priority,
                label,
                HostRouteSource.PAIRING,
                lastReadyAt,
                lastReadyAt?.let { id },
            )

        fun draft(
            address: String,
            port: String,
            label: String,
        ): PairedHostRouteDraft = PairedHostRouteDraft(address, port, label, enabled = true)
    }
}
