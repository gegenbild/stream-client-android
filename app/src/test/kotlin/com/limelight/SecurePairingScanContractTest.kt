package com.limelight

import android.app.Activity
import android.content.Intent
import com.google.zxing.client.android.Intents
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** Verifies that the secure scanner contract cannot carry a decoded bearer between Activities. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class SecurePairingScanContractTest {
    /** Cancellation carries no parser result or invitation material. */
    @Test
    fun cancelledActivityReturnsCancelled() {
        assertEquals(
            SecurePairingScanResult.Cancelled,
            SecurePairingScanContract().parseResult(Activity.RESULT_CANCELED, null),
        )
    }

    /** Every shared intake disposition maps to one minimal sanitized contract result. */
    @Test
    fun intakeDispositionsRoundTripWithoutBearerFields() {
        val contract = SecurePairingScanContract()
        val results =
            listOf(
                PairingInvitationIntakeResult.Review("session-1") to
                    SecurePairingScanResult.Review("session-1"),
                PairingInvitationIntakeResult.Invalid to SecurePairingScanResult.Invalid,
                PairingInvitationIntakeResult.Unavailable to SecurePairingScanResult.Unavailable,
            )

        for ((intake, expected) in results) {
            val intent = SecurePairingScanContract.resultIntent(intake)
            assertNull(intent.data)
            assertNull(intent.clipData)
            assertFalse(intent.hasExtra(Intents.Scan.RESULT))
            assertEquals(expected, contract.parseResult(Activity.RESULT_OK, intent))
        }
    }

    /** Generic ZXing raw-result carriers are rejected instead of entering compatibility parsing. */
    @Test
    fun genericRawBarcodeResultIsRejected() {
        val rawResult =
            Intent().putExtra(
                Intents.Scan.RESULT,
                "moonlight://pair?host=legacy.local&pin=1234",
            )

        assertEquals(
            SecurePairingScanResult.Unavailable,
            SecurePairingScanContract().parseResult(Activity.RESULT_OK, rawResult),
        )
    }

    /** Empty, ambiguous, and unknown sanitized results all fail closed as unavailable. */
    @Test
    fun malformedPrivateResultsFailClosed() {
        val contract = SecurePairingScanContract()
        val malformed =
            listOf(
                Intent().putExtra(SecurePairingScanContract.EXTRA_SESSION_ID, ""),
                Intent().putExtra(SecurePairingScanContract.EXTRA_ERROR, 99),
                Intent()
                    .putExtra(SecurePairingScanContract.EXTRA_SESSION_ID, "session")
                    .putExtra(
                        SecurePairingScanContract.EXTRA_ERROR,
                        SecurePairingScanContract.ERROR_INVALID,
                    ),
            )

        for (intent in malformed) {
            assertEquals(
                SecurePairingScanResult.Unavailable,
                contract.parseResult(Activity.RESULT_OK, intent),
            )
        }
    }
}
