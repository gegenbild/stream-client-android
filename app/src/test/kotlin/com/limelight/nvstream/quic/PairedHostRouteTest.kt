package com.limelight.nvstream.quic

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Exercises immutable Paired Host Route validation and ownership.
 */
class PairedHostRouteTest {
    /**
     * Verifies complete Route state, canonicalization, and defensive Host ID ownership.
     */
    @Test
    fun retainsCompleteCanonicalRouteState() {
        val suppliedHostId = ByteArray(16) { (it + 1).toByte() }
        val route =
            PairedHostRoute(
                suppliedHostId,
                42,
                "[2001:0DB8:0:0:0:0:0:8]",
                62000,
                true,
                3,
                "Public IPv6",
                HostRouteSource.MANUAL,
                123456789L,
                7,
                2,
                3,
            )
        suppliedHostId[0] = 0

        val expectedHostId = ByteArray(16) { (it + 1).toByte() }
        assertArrayEquals(expectedHostId, route.hostId)
        assertEquals(42, route.routeId)
        assertEquals("2001:db8::8", route.routeHost)
        assertEquals(HostRouteLocatorKind.IPV6, route.locatorKind)
        assertEquals(62000, route.quicPort)
        assertTrue(route.enabled)
        assertEquals(3, route.priority)
        assertEquals("Public IPv6", route.label)
        assertEquals(HostRouteSource.MANUAL, route.source)
        assertEquals(123456789L, route.lastReadyAtEpochMillis)
        assertEquals(7L, route.readySequence)
        assertEquals(2L, route.coordinateGeneration)
        assertEquals(3L, route.editRevision)

        val returnedHostId = route.hostId
        returnedHostId[0] = 99
        assertFalse(returnedHostId.contentEquals(route.hostId))
        assertTrue(
            route.contentEquals(
                PairedHostRoute(
                    expectedHostId,
                    42,
                    "2001:db8::8",
                    62000,
                    true,
                    3,
                    "Public IPv6",
                    HostRouteSource.MANUAL,
                    123456789L,
                    7,
                    2,
                    3,
                ),
            ),
        )
        assertFalse(route.contentEquals(null))
    }

    /**
     * Verifies malformed identity, stable ID, port, priority, label, and READY time are rejected.
     */
    @Test
    fun rejectsMalformedRouteState() {
        val valid = ByteArray(16)
        val invalidFactories =
            listOf<() -> PairedHostRoute>(
                {
                    PairedHostRoute(
                        ByteArray(15),
                        1,
                        "host.example",
                        47989,
                        true,
                        0,
                        null,
                        HostRouteSource.PAIRING,
                        null,
                    )
                },
                {
                    PairedHostRoute(
                        valid,
                        0,
                        "host.example",
                        47989,
                        true,
                        0,
                        null,
                        HostRouteSource.PAIRING,
                        null,
                    )
                },
                {
                    PairedHostRoute(
                        valid,
                        1,
                        "fe80::1",
                        47989,
                        true,
                        0,
                        null,
                        HostRouteSource.PAIRING,
                        null,
                    )
                },
                {
                    PairedHostRoute(
                        valid,
                        1,
                        "host.example",
                        0,
                        true,
                        0,
                        null,
                        HostRouteSource.PAIRING,
                        null,
                    )
                },
                {
                    PairedHostRoute(
                        valid,
                        1,
                        "host.example",
                        47989,
                        true,
                        8,
                        null,
                        HostRouteSource.PAIRING,
                        null,
                    )
                },
                {
                    PairedHostRoute(
                        valid,
                        1,
                        "host.example",
                        47989,
                        true,
                        0,
                        " label ",
                        HostRouteSource.PAIRING,
                        null,
                    )
                },
                {
                    PairedHostRoute(
                        valid,
                        1,
                        "host.example",
                        47989,
                        true,
                        0,
                        "bad\nlabel",
                        HostRouteSource.PAIRING,
                        null,
                    )
                },
                {
                    PairedHostRoute(
                        valid,
                        1,
                        "host.example",
                        47989,
                        true,
                        0,
                        null,
                        HostRouteSource.PAIRING,
                        -1,
                    )
                },
                {
                    PairedHostRoute(
                        valid,
                        1,
                        "host.example",
                        47989,
                        true,
                        0,
                        null,
                        HostRouteSource.PAIRING,
                        1,
                        null,
                    )
                },
                {
                    PairedHostRoute(
                        valid,
                        1,
                        "host.example",
                        47989,
                        true,
                        0,
                        null,
                        HostRouteSource.PAIRING,
                        null,
                        1,
                    )
                },
                {
                    PairedHostRoute(
                        valid,
                        1,
                        "host.example",
                        47989,
                        true,
                        0,
                        null,
                        HostRouteSource.PAIRING,
                        1,
                        0,
                    )
                },
                {
                    PairedHostRoute(
                        valid,
                        1,
                        "host.example",
                        47989,
                        true,
                        0,
                        null,
                        HostRouteSource.PAIRING,
                        null,
                        null,
                        0,
                        1,
                    )
                },
                {
                    PairedHostRoute(
                        valid,
                        1,
                        "host.example",
                        47989,
                        true,
                        0,
                        null,
                        HostRouteSource.PAIRING,
                        null,
                        null,
                        1,
                        0,
                    )
                },
            )
        for (factory in invalidFactories) {
            assertThrows(IllegalArgumentException::class.java) { factory() }
        }
    }

    /**
     * Verifies persisted source values are stable and unknown values fail closed.
     */
    @Test
    fun decodesOnlyKnownSources() {
        assertEquals(HostRouteSource.PAIRING, HostRouteSource.fromStorageValue(1))
        assertEquals(HostRouteSource.MANUAL, HostRouteSource.fromStorageValue(2))
        assertEquals(HostRouteSource.MIGRATED, HostRouteSource.fromStorageValue(3))
        assertThrows(IllegalArgumentException::class.java) {
            HostRouteSource.fromStorageValue(4)
        }
    }
}
