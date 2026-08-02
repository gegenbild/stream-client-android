package com.limelight

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.ViewModelStore
import com.limelight.nvstream.quic.PairedHostRoute
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/** Exercises configuration-retained Route state and its narrow ViewModel factory. */
class PairedHostRoutesViewModelTest {
    /** Verifies refreshed controller state remains owned by the ViewModelStore. */
    @Test
    fun viewModelRetainsAuthoritativeRouteSnapshot() {
        val gateway = EmptyGateway()
        val store = ViewModelStore()
        try {
            val first =
                ViewModelProvider(
                    store,
                    PairedHostRoutesViewModelFactory(HOST_ID, gateway),
                )[PairedHostRoutesViewModel::class.java]
            first.refresh()
            val replacement =
                ViewModelProvider(
                    store,
                    PairedHostRoutesViewModelFactory(HOST_ID, gateway),
                )[PairedHostRoutesViewModel::class.java]

            assertEquals(first, replacement)
            assertEquals(1, gateway.loads)
            assertEquals(first.models.value, replacement.models.value)
        } finally {
            store.clear()
        }
    }

    /** Verifies the factory refuses unrelated lifecycle state types. */
    @Test
    fun factoryRejectsUnrelatedViewModel() {
        assertThrows(IllegalArgumentException::class.java) {
            PairedHostRoutesViewModelFactory(HOST_ID, EmptyGateway())
                .create(UnrelatedViewModel::class.java)
        }
    }

    private class UnrelatedViewModel : ViewModel()

    private class EmptyGateway : PairedHostRoutesGateway {
        var loads = 0

        override fun loadRoutes(hostId: ByteArray): List<PairedHostRoute> {
            loads++
            return emptyList()
        }

        override fun addRoute(
            hostId: ByteArray,
            address: String,
            port: Int,
            enabled: Boolean,
            label: String?,
        ): PairedHostRoute = error("unused")

        override fun updateRoute(
            hostId: ByteArray,
            routeId: Long,
            expectedEditRevision: Long,
            address: String,
            port: Int,
            enabled: Boolean,
            label: String?,
        ): PairedHostRoute = error("unused")

        override fun setRouteEnabled(
            hostId: ByteArray,
            routeId: Long,
            expectedEditRevision: Long,
            enabled: Boolean,
        ): PairedHostRoute = error("unused")

        override fun reorderRoutes(
            hostId: ByteArray,
            orderedRouteIds: List<Long>,
        ): List<PairedHostRoute> = error("unused")

        override fun deleteRoute(
            hostId: ByteArray,
            routeId: Long,
            expectedEditRevision: Long,
        ): Boolean = error("unused")
    }

    private companion object {
        const val HOST_ID = "00112233-4455-6677-0123-456701234567"
    }
}
