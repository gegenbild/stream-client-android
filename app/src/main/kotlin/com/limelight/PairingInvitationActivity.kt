package com.limelight

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import com.limelight.nvstream.quic.QuicSecurityRuntime

/**
 * Exported, no-history trampoline for an external protocol-v1 Sunshine invitation.
 *
 * <p>The Android system retains the original launch Intent independently of the app-side Intent
 * object. This Activity therefore displays no UI and exists only long enough to parse and transfer
 * the invitation into [QuicSecurityRuntime]. It then starts the non-exported
 * [PairingInvitationReviewActivity] using an explicit Intent that contains only an opaque
 * process-local session identifier, and finishes the ActivityRecord that held the bearer URI.
 */
class PairingInvitationActivity : Activity() {
    /**
     * Consume the external Intent exactly once and hand off only non-sensitive review state.
     *
     * @param savedInstanceState Framework state. A recreated trampoline rejects the stale launch
     * instead of consuming the invitation again.
     */
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)

        val action = intent.action
        val invitationUri = intent.dataString
        clearAppSideIntent(intent)

        val reviewIntent =
            if (savedInstanceState != null || action != Intent.ACTION_VIEW || invitationUri == null) {
                PairingReviewContract.errorIntent(
                    this,
                    PairingReviewContract.ERROR_INVALID,
                )
            } else {
                transferInvitation(invitationUri)
            }

        try {
            startActivity(reviewIntent)
        } catch (_: RuntimeException) {
            reviewIntent
                .getStringExtra(PairingReviewContract.EXTRA_SESSION_ID)
                ?.let { sessionId ->
                    runtimeOrNull()?.cancel(sessionId)
                }
        } finally {
            finish()
        }
    }

    /**
     * Parse an invitation into the process runtime without starting any network operation.
     *
     * @param invitationUri Complete canonical invitation spelling.
     * @return Sanitized explicit review Intent.
     */
    private fun transferInvitation(invitationUri: String): Intent {
        return when (val result = PairingInvitationIntake.open(runtimeOrNull(), invitationUri)) {
            is PairingInvitationIntakeResult.Review -> {
                PairingReviewContract.sessionIntent(this, result.sessionId)
            }

            PairingInvitationIntakeResult.Invalid -> {
                PairingReviewContract.errorIntent(
                    this,
                    PairingReviewContract.ERROR_INVALID,
                )
            }

            PairingInvitationIntakeResult.Unavailable -> {
                PairingReviewContract.errorIntent(
                    this,
                    PairingReviewContract.ERROR_UNAVAILABLE,
                )
            }
        }
    }

    /**
     * Get the application security runtime without allowing a bad process state to retain the URI.
     *
     * @return Runtime, or `null` when QUIC security is unavailable.
     */
    private fun runtimeOrNull(): QuicSecurityRuntime? =
        try {
            (application as ArtemisApplication).quicSecurityRuntime
        } catch (_: RuntimeException) {
            null
        }

    /**
     * Remove all app-visible carriers that could duplicate an invitation.
     *
     * <p>This does not mutate system_server's ActivityRecord; finishing this trampoline is the
     * operation that bounds that system-owned copy without removing a caller-owned task.
     *
     * @param source External launch Intent.
     */
    private fun clearAppSideIntent(source: Intent) {
        source.data = null
        source.clipData = null
        source.selector = null
        source.replaceExtras(null as Bundle?)
    }
}

/**
 * Explicit, non-sensitive contract from the exported trampoline to the non-exported review UI.
 */
internal object PairingReviewContract {
    /** Internal action accepted by the review Activity. */
    const val ACTION_REVIEW = "com.limelight.action.REVIEW_PAIRING_INVITATION"

    /** Extra carrying an opaque process-local runtime session identifier. */
    const val EXTRA_SESSION_ID = "pairing_session_id"

    /** Extra carrying a non-sensitive launch failure category. */
    const val EXTRA_ERROR = "pairing_error"

    /** No launch error. */
    const val ERROR_NONE = 0

    /** The external invitation was missing or malformed. */
    const val ERROR_INVALID = 1

    /** The QUIC runtime was unavailable. */
    const val ERROR_UNAVAILABLE = 2

    /**
     * Create an explicit review launch for an active process session.
     *
     * @param owner Trampoline owner.
     * @param sessionId Opaque process-local session identifier.
     * @return Sanitized explicit Intent in the isolated review task.
     */
    fun sessionIntent(
        owner: Context,
        sessionId: String,
    ): Intent =
        baseIntent(owner)
            .putExtra(EXTRA_SESSION_ID, sessionId)

    /**
     * Create an explicit review launch for a non-sensitive failure.
     *
     * @param owner Trampoline owner.
     * @param error Stable failure category.
     * @return Sanitized explicit Intent in the isolated review task.
     */
    fun errorIntent(
        owner: Context,
        error: Int,
    ): Intent =
        baseIntent(owner)
            .putExtra(EXTRA_ERROR, error)

    /**
     * Construct the isolated-task review Intent shared by every outcome.
     *
     * @param owner Trampoline owner.
     * @return Explicit internal Intent with no URI, ClipData, or invitation material.
     */
    private fun baseIntent(owner: Context): Intent =
        Intent(owner, PairingInvitationReviewActivity::class.java)
            .setAction(ACTION_REVIEW)
            .addFlags(
                Intent.FLAG_ACTIVITY_NEW_TASK or
                    Intent.FLAG_ACTIVITY_CLEAR_TOP or
                    Intent.FLAG_ACTIVITY_SINGLE_TOP,
            )
}
