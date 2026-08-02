package com.limelight.nvstream.quic

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * Exercises strict, network-free Pairing route selection and canonicalization.
 */
class PairingRouteResolverTest {
    /**
     * Verifies trusted explicit routing wins over the invitation hint and manual input.
     */
    @Test
    fun explicitRouteHasStrictPrecedence() {
        val route =
            requireNotNull(
                PairingRouteResolver.resolve(
                    "EXAMPLE.com",
                    "hint.local",
                    "manual.local",
                ),
            )

        assertEquals("example.com", route.host)
        assertEquals(PairingRouteSource.EXPLICIT, route.source)
    }

    /**
     * Verifies invitation hints win only when no explicit route exists.
     */
    @Test
    fun invitationHintPrecedesManualRoute() {
        val route =
            requireNotNull(
                PairingRouteResolver.resolve(
                    null,
                    "sunshine.local",
                    "manual.local",
                ),
            )

        assertEquals("sunshine.local", route.host)
        assertEquals(PairingRouteSource.INVITATION_HINT, route.source)
    }

    /**
     * Verifies manual input is required only when neither higher-priority source exists.
     */
    @Test
    fun manualRouteIsLastAndMayBeMissing() {
        assertNull(PairingRouteResolver.resolve(null, null, null))
        val route =
            requireNotNull(
                PairingRouteResolver.resolve(
                    null,
                    null,
                    "192.168.1.10",
                ),
            )

        assertEquals("192.168.1.10", route.host)
        assertEquals(PairingRouteSource.MANUAL, route.source)
    }

    /**
     * Verifies DNS internationalization, IPv4, and bracketed/unbracketed IPv6 support.
     */
    @Test
    fun canonicalizesSupportedHostForms() {
        assertEquals("example.com", PairingRouteResolver.validateHost("EXAMPLE.com"))
        assertEquals("xn--bcher-kva.example", PairingRouteResolver.validateHost("bücher.example"))
        assertEquals("10.0.0.1", PairingRouteResolver.validateHost("10.0.0.1"))
        assertEquals("2001:db8::1", PairingRouteResolver.validateHost("[2001:DB8::1]"))
        assertEquals(
            "::ffff:c000:280",
            PairingRouteResolver.validateHost("::ffff:192.0.2.128"),
        )
        assertEquals("::", PairingRouteResolver.validateHost("::"))
    }

    /**
     * Verifies whitespace, controls, ambiguous IPv4, zones, bad DNS, and bad IPv6 fail closed.
     */
    @Test
    fun rejectsUnsafeOrAmbiguousRoutes() {
        val invalid =
            listOf(
                "",
                " host.local",
                "host.local ",
                "host local",
                "host\u0000.local",
                "host\n.local",
                "pair..local",
                "-host.local",
                "host-.local",
                "host.local.",
                "01.2.3.4",
                "256.2.3.4",
                "1.2.3",
                "1234",
                "[2001:db8::1",
                "2001:db8::1]",
                "2001::db8::1",
                "1:2:3:4:5:6:7",
                "1:2:3:4:5:6:7:8:9",
                "192.0.2.1::",
                "fe80::1",
                "febf:ffff::1",
                "fe80::1%wlan0",
            )

        for (candidate in invalid) {
            assertThrows(
                "Expected rejection for route spelling",
                IllegalArgumentException::class.java,
            ) {
                PairingRouteResolver.validateHost(candidate)
            }
        }
    }

    /**
     * Verifies a malformed higher-priority source never silently falls back to a lower source.
     */
    @Test
    fun malformedHigherPriorityRouteDoesNotFallBack() {
        assertThrows(IllegalArgumentException::class.java) {
            PairingRouteResolver.resolve("bad route", "hint.local", "manual.local")
        }
        assertThrows(IllegalArgumentException::class.java) {
            PairingRouteResolver.resolve(null, "bad route", "manual.local")
        }
    }
}
