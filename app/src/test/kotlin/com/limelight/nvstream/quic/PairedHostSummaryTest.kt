package com.limelight.nvstream.quic

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** Exercises Route-independent Paired Host directory summary invariants. */
class PairedHostSummaryTest {
    /** Verifies an enabled preferred Route is canonical and identity bytes are defensive. */
    @Test
    fun retainsCanonicalPreferredRouteAndDefensiveIdentity() {
        val supplied = ByteArray(16) { (it + 1).toByte() }
        val summary = PairedHostSummary(supplied, 3, 2, "[2001:0DB8::8]", 62_000)
        supplied[0] = 0

        assertEquals("2001:db8::8", summary.routeHost)
        assertEquals(62_000, summary.quicPort)
        assertEquals(3, summary.routeCount)
        assertEquals(2, summary.enabledRouteCount)
        val returned = summary.hostId
        returned[0] = 0
        assertFalse(returned.contentEquals(summary.hostId))
        assertTrue(
            summary.contentEquals(
                PairedHostSummary(
                    ByteArray(16) { (it + 1).toByte() },
                    3,
                    2,
                    "2001:db8::8",
                    62_000,
                ),
            ),
        )
        assertFalse(summary.contentEquals(null))
    }

    /** Verifies a Host with no enabled Route retains identity without fake coordinates. */
    @Test
    fun permitsRouteLessPairedHost() {
        val summary = PairedHostSummary(ByteArray(16), 2, 0, null, null)

        assertEquals(2, summary.routeCount)
        assertEquals(0, summary.enabledRouteCount)
        assertNull(summary.routeHost)
        assertNull(summary.quicPort)
    }

    /** Verifies malformed counts and partial preferred coordinates fail closed. */
    @Test
    fun rejectsInconsistentDirectoryState() {
        val invalid =
            listOf<() -> PairedHostSummary>(
                { PairedHostSummary(ByteArray(15), 0, 0, null, null) },
                { PairedHostSummary(ByteArray(16), -1, 0, null, null) },
                { PairedHostSummary(ByteArray(16), 9, 0, null, null) },
                { PairedHostSummary(ByteArray(16), 1, 2, "host.example", 47_989) },
                { PairedHostSummary(ByteArray(16), 1, 0, "host.example", 47_989) },
                { PairedHostSummary(ByteArray(16), 1, 1, null, 47_989) },
                { PairedHostSummary(ByteArray(16), 1, 1, "host.example", null) },
                { PairedHostSummary(ByteArray(16), 1, 1, "host.example", 0) },
            )
        invalid.forEach { factory ->
            assertThrows(IllegalArgumentException::class.java) { factory() }
        }
    }
}
