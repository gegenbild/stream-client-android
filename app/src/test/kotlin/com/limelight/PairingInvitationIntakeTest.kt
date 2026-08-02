package com.limelight

import com.limelight.nvstream.quic.PairingRouteSource
import com.limelight.nvstream.quic.PairingSessionPhase
import com.limelight.nvstream.quic.PairingSessionSnapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Test

/** Verifies that every invitation source shares one strict, sanitized ingress boundary. */
class PairingInvitationIntakeTest {
    /** The exact URI reaches the domain parser and only its opaque session ID leaves intake. */
    @Test
    fun acceptedInvitationReturnsOnlySessionIdentifier() {
        val exactUri = "sunshine://pair/v1/exact"
        var receivedUri: String? = null

        val result =
            PairingInvitationIntake.open(exactUri) { invitationUri ->
                receivedUri = invitationUri
                snapshot("session-7")
            }

        assertEquals(exactUri, receivedUri)
        assertEquals(
            PairingInvitationIntakeResult.Review("session-7"),
            result,
        )
    }

    /** Canonical-parser rejections remain a distinct invalid-input disposition. */
    @Test
    fun parserRejectionReturnsInvalid() {
        val result =
            PairingInvitationIntake.open("moonlight://pair?pin=1234") {
                throw IllegalArgumentException("not protocol v1")
            }

        assertSame(PairingInvitationIntakeResult.Invalid, result)
    }

    /** Runtime capacity and lifecycle failures do not masquerade as malformed QR data. */
    @Test
    fun runtimeFailureReturnsUnavailable() {
        val result =
            PairingInvitationIntake.open("sunshine://pair/v1/example") {
                throw IllegalStateException("session capacity reached")
            }

        assertSame(PairingInvitationIntakeResult.Unavailable, result)
    }

    /** A missing process runtime rejects intake without invoking another parser or protocol. */
    @Test
    fun missingRuntimeReturnsUnavailable() {
        assertSame(
            PairingInvitationIntakeResult.Unavailable,
            PairingInvitationIntake.open(null, "sunshine://pair/v1/example"),
        )
    }

    private companion object {
        /**
         * Build one non-sensitive domain snapshot for the intake seam.
         *
         * @param sessionId Opaque session identifier.
         * @return Review-phase snapshot.
         */
        fun snapshot(sessionId: String): PairingSessionSnapshot =
            PairingSessionSnapshot(
                sessionId,
                "01020304-0506-0708-090a-0b0c0d0e0f10",
                "41:42:43:44:45:46:47:48",
                47989,
                "sunshine.local",
                PairingRouteSource.INVITATION_HINT,
                PairingSessionPhase.REVIEW,
            )
    }
}
