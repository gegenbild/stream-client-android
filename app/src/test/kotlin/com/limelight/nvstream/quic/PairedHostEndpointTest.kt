package com.limelight.nvstream.quic

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Exercises immutable paired Host endpoint validation and ownership.
 */
class PairedHostEndpointTest {
    /**
     * Verifies canonical routing and defensive Host ID ownership.
     */
    @Test
    fun canonicalizesAndDefensivelyCopiesHostId() {
        val hostId = ByteArray(16) { (it + 1).toByte() }
        val endpoint = PairedHostEndpoint(hostId, "[2001:DB8::1]", 65_535)
        hostId[0] = 99

        val expected = ByteArray(16) { (it + 1).toByte() }
        assertArrayEquals(expected, endpoint.hostId)
        assertEquals("2001:db8::1", endpoint.routeHost)
        assertEquals(65_535, endpoint.quicPort)

        val returned = endpoint.hostId
        returned[0] = 88
        assertFalse(returned.contentEquals(endpoint.hostId))
        assertTrue(endpoint.contentEquals(PairedHostEndpoint(expected, "2001:db8::1", 65_535)))
        assertFalse(endpoint.contentEquals(PairedHostEndpoint(expected, "2001:db8::1", 65_534)))
    }

    /**
     * Verifies malformed identity, route, and port input is rejected.
     */
    @Test
    fun rejectsMalformedEndpoint() {
        assertThrows(IllegalArgumentException::class.java) {
            PairedHostEndpoint(ByteArray(15), "host.example", 47989)
        }
        assertThrows(IllegalArgumentException::class.java) {
            PairedHostEndpoint(ByteArray(16), "bad route", 47989)
        }
        assertThrows(IllegalArgumentException::class.java) {
            PairedHostEndpoint(ByteArray(16), "host.example", 0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            PairedHostEndpoint(ByteArray(16), "host.example", 65_536)
        }
    }
}
