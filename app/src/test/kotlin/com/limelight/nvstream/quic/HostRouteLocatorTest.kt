package com.limelight.nvstream.quic

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Exercises canonical, network-free Host Route locator parsing.
 */
class HostRouteLocatorTest {
    /**
     * Verifies typed DNS and IPv4 canonicalization without accepting ambiguous numeric input.
     */
    @Test
    fun parsesDnsAndIpv4WithoutResolution() {
        val dns = HostRouteLocator.parse("BÜCHER.Example")
        assertEquals(HostRouteLocatorKind.DNS, dns.kind)
        assertEquals("xn--bcher-kva.example", dns.value)
        assertEquals(dns, HostRouteLocator.parse("xn--bcher-kva.example"))
        assertEquals(dns.hashCode(), HostRouteLocator.parse("BÜCHER.EXAMPLE").hashCode())
        assertEquals(dns.value, dns.toString())
        assertTrue(dns.contentEquals(HostRouteLocator.parse("BÜCHER.Example")))
        assertFalse(dns.contentEquals(null))

        val ipv4 = HostRouteLocator.parse("192.0.2.128")
        assertEquals(HostRouteLocatorKind.IPV4, ipv4.kind)
        assertEquals("192.0.2.128", ipv4.value)
        assertThrows(IllegalArgumentException::class.java) {
            HostRouteLocator.parse("192.000.2.128")
        }
    }

    /**
     * Verifies equivalent IPv6 spellings collapse to one deterministic Route locator.
     */
    @Test
    fun canonicalizesEquivalentIpv6Spellings() {
        val spellings =
            listOf(
                "[2001:0DB8:0:0:0:0:0:1]",
                "2001:db8::1",
                "2001:db8:0:0:0::1",
            )
        for (spelling in spellings) {
            val locator = HostRouteLocator.parse(spelling)
            assertEquals(HostRouteLocatorKind.IPV6, locator.kind)
            assertEquals("2001:db8::1", locator.value)
        }
        assertEquals("::", HostRouteLocator.parse("0:0:0:0:0:0:0:0").value)
        assertEquals("1:0:0:2::3", HostRouteLocator.parse("1:0:0:2:0:0:0:3").value)
        assertEquals("1:2:3:4:5:6:7:0", HostRouteLocator.parse("1:2:3:4:5:6:7::").value)
        assertEquals("::ffff:c000:280", HostRouteLocator.parse("::ffff:192.0.2.128").value)
        assertEquals("::ffff:c000:280", HostRouteLocator.parse("::ffff:c000:0280").value)
    }

    /**
     * Verifies scoped and every fe80::/10 boundary address fail closed.
     */
    @Test
    fun rejectsScopedAndLinkLocalIpv6() {
        val rejected =
            listOf(
                "fe80::",
                "fe80::1%3",
                "[fe80::1%wlan0]",
                "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                "[host.example]",
                "[192.0.2.1]",
                "192.0.2.1::",
                "1::2::3",
            )
        for (candidate in rejected) {
            assertThrows(candidate, IllegalArgumentException::class.java) {
                HostRouteLocator.parse(candidate)
            }
        }
        assertEquals("fec0::1", HostRouteLocator.parse("fec0::1").value)
    }

    /**
     * Verifies persisted enum values are stable and unknown values fail closed.
     */
    @Test
    fun decodesOnlyKnownLocatorKinds() {
        assertEquals(HostRouteLocatorKind.DNS, HostRouteLocatorKind.fromStorageValue(1))
        assertEquals(HostRouteLocatorKind.IPV4, HostRouteLocatorKind.fromStorageValue(2))
        assertEquals(HostRouteLocatorKind.IPV6, HostRouteLocatorKind.fromStorageValue(3))
        assertThrows(IllegalArgumentException::class.java) {
            HostRouteLocatorKind.fromStorageValue(0)
        }
    }
}
