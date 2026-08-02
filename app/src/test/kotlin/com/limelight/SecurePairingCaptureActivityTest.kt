package com.limelight

import android.app.Activity
import android.content.Context
import android.content.pm.ActivityInfo
import android.view.WindowManager
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.Shadows.shadowOf

/** Verifies the app-owned QR camera surface remains private and capture-protected. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class SecurePairingCaptureActivityTest {
    /** FLAG_SECURE is already present when the embedded capture Activity returns from onCreate. */
    @Test
    fun scannerWindowIsSecureBeforeItCanBecomeVisible() {
        val controller =
            Robolectric
                .buildActivity(SecurePairingCaptureActivity::class.java)
                .create()
        try {
            val flags = controller.get().window.attributes.flags
            assertTrue(flags and WindowManager.LayoutParams.FLAG_SECURE != 0)
        } finally {
            controller.destroy()
        }
    }

    /** The scanner cannot be launched externally and follows every physical device rotation. */
    @Test
    @Suppress("DEPRECATION")
    fun scannerManifestBoundaryIsPrivateAndRotationSafe() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val activityInfo =
            context.packageManager.getActivityInfo(
                android.content.ComponentName(
                    context,
                    SecurePairingCaptureActivity::class.java,
                ),
                0,
            )

        assertFalse(activityInfo.exported)
        assertEquals(ActivityInfo.SCREEN_ORIENTATION_FULL_SENSOR, activityInfo.screenOrientation)
    }

    /** Decoded bearer text is consumed in-process and never enters the Android result Intent. */
    @Test
    fun acceptedDecodeReturnsOnlyOpaqueSessionIdentifier() {
        val controller =
            Robolectric
                .buildActivity(SecurePairingCaptureActivity::class.java)
                .create()
        try {
            val activity = controller.get()
            val bearer = "sunshine://pair/v1/in-process-bearer"
            var received: String? = null
            activity.pairingInvitationIntake = { contents ->
                received = contents
                PairingInvitationIntakeResult.Review("review-session-12")
            }

            activity.onDecodedContents(bearer)

            assertEquals(bearer, received)
            val shadow = shadowOf(activity)
            assertEquals(Activity.RESULT_OK, shadow.resultCode)
            val resultIntent = requireNotNull(shadow.resultIntent)
            assertEquals(
                setOf(SecurePairingScanContract.EXTRA_SESSION_ID),
                resultIntent.extras?.keySet(),
            )
            assertEquals(
                "review-session-12",
                resultIntent.getStringExtra(SecurePairingScanContract.EXTRA_SESSION_ID),
            )
            assertFalse(resultIntent.toString().contains(bearer))
            assertEquals(
                SecurePairingScanResult.Review("review-session-12"),
                SecurePairingScanContract().parseResult(shadow.resultCode, resultIntent),
            )
            assertTrue(activity.isFinishing)
        } finally {
            controller.destroy()
        }
    }

    /** The production shared parser rejects the legacy PIN QR protocol inside the secure Activity. */
    @Test
    fun legacyPinDecodeReturnsOnlyInvalidDisposition() {
        val controller =
            Robolectric
                .buildActivity(SecurePairingCaptureActivity::class.java)
                .create()
        try {
            val activity = controller.get()
            val legacy = "moonlight://pair?host=legacy.local&pin=1234"

            activity.onDecodedContents(legacy)

            val shadow = shadowOf(activity)
            val resultIntent = requireNotNull(shadow.resultIntent)
            assertFalse(resultIntent.toString().contains(legacy))
            assertEquals(
                SecurePairingScanResult.Invalid,
                SecurePairingScanContract().parseResult(shadow.resultCode, resultIntent),
            )
        } finally {
            controller.destroy()
            val application =
                ApplicationProvider.getApplicationContext<ArtemisApplication>()
            application.quicSecurityRuntime.close()
        }
    }

    /** Only the first decoder callback can claim and finish one scanner Activity. */
    @Test
    fun repeatedDecodeCannotReplaceClaimedReview() {
        val controller =
            Robolectric
                .buildActivity(SecurePairingCaptureActivity::class.java)
                .create()
        try {
            val activity = controller.get()
            var intakeCalls = 0
            activity.pairingInvitationIntake = {
                ++intakeCalls
                PairingInvitationIntakeResult.Review("first-session")
            }

            activity.onDecodedContents("first")
            activity.onDecodedContents("second")

            assertEquals(1, intakeCalls)
            assertEquals(
                "first-session",
                requireNotNull(shadowOf(activity).resultIntent)
                    .getStringExtra(SecurePairingScanContract.EXTRA_SESSION_ID),
            )
        } finally {
            controller.destroy()
        }
    }

    /** Unexpected intake failures close the scanner with a sanitized unavailable disposition. */
    @Test
    fun intakeExceptionFailsClosedWithoutBearerResult() {
        val controller =
            Robolectric
                .buildActivity(SecurePairingCaptureActivity::class.java)
                .create()
        try {
            val activity = controller.get()
            val bearer = "sunshine://pair/v1/failing-bearer"
            activity.pairingInvitationIntake = {
                throw IllegalStateException("injected failure")
            }

            activity.onDecodedContents(bearer)

            val shadow = shadowOf(activity)
            val resultIntent = requireNotNull(shadow.resultIntent)
            assertFalse(resultIntent.toString().contains(bearer))
            assertEquals(
                SecurePairingScanResult.Unavailable,
                SecurePairingScanContract().parseResult(shadow.resultCode, resultIntent),
            )
        } finally {
            controller.destroy()
        }
    }
}
