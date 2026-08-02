package com.limelight

import android.app.Activity
import android.content.Context
import android.content.Intent
import androidx.activity.result.contract.ActivityResultContract
import com.journeyapps.barcodescanner.ScanOptions

/**
 * Non-sensitive result returned by the app-owned QR capture Activity.
 */
internal sealed interface SecurePairingScanResult {
    /**
     * A scanned invitation was parsed and retained for review.
     *
     * @property sessionId Opaque process-local pairing review identifier.
     */
    data class Review(
        val sessionId: String,
    ) : SecurePairingScanResult

    /** The user left the scanner before decoding a QR code. */
    data object Cancelled : SecurePairingScanResult

    /** The decoded QR text was not a canonical protocol-v1 invitation. */
    data object Invalid : SecurePairingScanResult

    /** The process runtime could not retain the decoded invitation. */
    data object Unavailable : SecurePairingScanResult
}

/**
 * Activity-result contract that transports only sanitized pairing state out of the camera UI.
 *
 * <p>[SecurePairingCaptureActivity] consumes the raw decoded bearer inside the app process. Unlike
 * the generic JourneyApps result contract, this contract never places QR contents in an Android
 * result [Intent] or system-server Activity record.
 */
internal class SecurePairingScanContract :
    ActivityResultContract<ScanOptions, SecurePairingScanResult>() {
    /**
     * Build the explicit app-owned scanner launch.
     *
     * @param context Launching Activity context.
     * @param input QR-only scanner options.
     * @return Explicit scanner Intent.
     */
    override fun createIntent(
        context: Context,
        input: ScanOptions,
    ): Intent = input.createScanIntent(context)

    /**
     * Decode only the private sanitized result contract.
     *
     * @param resultCode Android Activity result code.
     * @param intent Result carrier containing no scanned text.
     * @return Stable non-sensitive scan result.
     */
    override fun parseResult(
        resultCode: Int,
        intent: Intent?,
    ): SecurePairingScanResult {
        if (resultCode != Activity.RESULT_OK || intent == null) {
            return SecurePairingScanResult.Cancelled
        }
        val keys = intent.extras?.keySet().orEmpty()
        if (keys == setOf(EXTRA_SESSION_ID)) {
            val sessionId = intent.getStringExtra(EXTRA_SESSION_ID)
            if (!sessionId.isNullOrEmpty()) {
                return SecurePairingScanResult.Review(sessionId)
            }
        }
        if (keys == setOf(EXTRA_ERROR)) {
            return when (intent.getIntExtra(EXTRA_ERROR, ERROR_UNAVAILABLE)) {
                ERROR_INVALID -> SecurePairingScanResult.Invalid
                else -> SecurePairingScanResult.Unavailable
            }
        }
        return SecurePairingScanResult.Unavailable
    }

    internal companion object {
        const val EXTRA_SESSION_ID = "secure_pairing_scan_session_id"
        const val EXTRA_ERROR = "secure_pairing_scan_error"
        const val ERROR_INVALID = 1
        const val ERROR_UNAVAILABLE = 2

        /**
         * Encode a strict intake disposition without copying invitation material.
         *
         * @param result Sanitized shared-intake result.
         * @return Minimal Activity result Intent.
         */
        fun resultIntent(result: PairingInvitationIntakeResult): Intent =
            when (result) {
                is PairingInvitationIntakeResult.Review -> {
                    Intent().putExtra(EXTRA_SESSION_ID, result.sessionId)
                }

                PairingInvitationIntakeResult.Invalid -> {
                    Intent().putExtra(EXTRA_ERROR, ERROR_INVALID)
                }

                PairingInvitationIntakeResult.Unavailable -> {
                    Intent().putExtra(EXTRA_ERROR, ERROR_UNAVAILABLE)
                }
            }
    }
}
