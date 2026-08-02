package com.limelight

import com.limelight.nvstream.quic.PairingSessionSnapshot
import com.limelight.nvstream.quic.QuicSecurityRuntime

/**
 * Sanitized result of opening one protocol-v1 pairing invitation.
 */
internal sealed interface PairingInvitationIntakeResult {
    /**
     * The strict invitation parser accepted the URI and retained a review session.
     *
     * @property sessionId Opaque process-local review session identifier.
     */
    data class Review(
        val sessionId: String,
    ) : PairingInvitationIntakeResult

    /** The supplied text was not a canonical `sunshine://pair/v1` invitation. */
    data object Invalid : PairingInvitationIntakeResult

    /** The process security runtime could not retain another review session. */
    data object Unavailable : PairingInvitationIntakeResult
}

/**
 * Single invitation-ingress boundary shared by external links, QR scans, and pasted links.
 *
 * <p>This class deliberately performs no alternate URI parsing. [QuicSecurityRuntime] delegates
 * to the canonical [com.limelight.nvstream.quic.PairingInvitation] parser and retains the secret
 * only in its bounded process session. Callers receive only a sanitized disposition and opaque
 * session identifier.
 */
internal object PairingInvitationIntake {
    /**
     * Open an invitation with the application security runtime.
     *
     * @param runtime Process security runtime, or `null` when QUIC support is unavailable.
     * @param invitationUri Exact scanned, pasted, or externally supplied invitation text.
     * @return Sanitized intake result.
     */
    fun open(
        runtime: QuicSecurityRuntime?,
        invitationUri: String,
    ): PairingInvitationIntakeResult {
        if (runtime == null) {
            return PairingInvitationIntakeResult.Unavailable
        }
        return open(invitationUri, runtime::openInvitation)
    }

    /**
     * Apply the shared exception-to-disposition policy around the strict domain parser.
     *
     * @param invitationUri Exact invitation text.
     * @param sessionOpener Strict domain operation that parses and retains the invitation.
     * @return Sanitized intake result.
     */
    internal fun open(
        invitationUri: String,
        sessionOpener: (String) -> PairingSessionSnapshot,
    ): PairingInvitationIntakeResult =
        try {
            PairingInvitationIntakeResult.Review(
                sessionOpener(invitationUri).sessionId,
            )
        } catch (_: IllegalArgumentException) {
            PairingInvitationIntakeResult.Invalid
        } catch (_: RuntimeException) {
            PairingInvitationIntakeResult.Unavailable
        }
}
