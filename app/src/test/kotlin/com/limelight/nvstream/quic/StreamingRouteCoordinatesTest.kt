package com.limelight.nvstream.quic

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** Exercises authenticated Streaming Route coordinate validation and value semantics. */
class StreamingRouteCoordinatesTest {
    /** Verifies canonical coordinates compare by exact Route locator and port. */
    @Test
    fun canonicalizesAndComparesExactCoordinates() {
        val coordinates = StreamingRouteCoordinates("[2001:DB8::7]", 47_989)
        val same = StreamingRouteCoordinates("2001:db8::7", 47_989)
        val differentPort = StreamingRouteCoordinates("2001:db8::7", 47_990)

        assertEquals("2001:db8::7", coordinates.routeHost)
        assertEquals(47_989, coordinates.quicPort)
        assertTrue(coordinates.contentEquals(same))
        assertFalse(coordinates.contentEquals(null))
        assertEquals(coordinates, same)
        assertEquals(coordinates.hashCode(), same.hashCode())
        assertNotEquals(coordinates, differentPort)
        assertNotEquals(coordinates, "2001:db8::7")
    }

    /** Verifies malformed locators and ports never enter authenticated state. */
    @Test
    fun rejectsInvalidCoordinates() {
        assertThrows(IllegalArgumentException::class.java) {
            StreamingRouteCoordinates("bad route", 47_989)
        }
        assertThrows(IllegalArgumentException::class.java) {
            StreamingRouteCoordinates("host.example", 0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            StreamingRouteCoordinates("host.example", 65_536)
        }
    }
}
