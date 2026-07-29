package com.limelight

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import androidx.test.core.app.ApplicationProvider
import com.limelight.nvstream.quic.PairingRouteSource
import com.limelight.nvstream.quic.PairingSessionPhase
import com.limelight.nvstream.quic.PairingSessionSnapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import java.nio.charset.StandardCharsets
import java.util.Base64

/**
 * Exercises invitation Intent sanitization, rotation state, cancellation, and flavor resolution.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class PairingInvitationActivityTest {
    /**
     * Verifies a valid VIEW URI is immediately removed and only a process-local ID is saved.
     */
    @Test
    fun consumesIntentWithoutSavingInvitationMaterial() {
        assumeTrue(BuildConfig.QUIC_TRANSPORT)
        val original = invitationUri("sunshine.local")
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(original))
        intent.putExtra("untrusted", original)
        val trampolineController =
            Robolectric
                .buildActivity(PairingInvitationActivity::class.java, intent)
                .create()
                .start()
                .resume()
        val trampoline = trampolineController.get()
        val reviewIntent = Shadows.shadowOf(trampoline).nextStartedActivity
        assertNotNull(reviewIntent)
        assertTrue(trampoline.isFinishing)
        assertNull(trampoline.intent.data)
        assertNull(trampoline.intent.clipData)
        assertNull(trampoline.intent.extras)
        assertNull(reviewIntent.data)
        assertNull(reviewIntent.clipData)
        assertEquals(
            PairingInvitationReviewActivity::class.java.name,
            reviewIntent.component?.className,
        )
        assertEquals(
            setOf(PairingReviewContract.EXTRA_SESSION_ID),
            reviewIntent.extras?.keySet(),
        )
        assertFalse(reviewIntent.toString().contains("sunshine://"))
        assertFalse(reviewIntent.toString().contains(original.substringAfter('#')))
        trampolineController.pause().stop().destroy()

        val controller =
            Robolectric
                .buildActivity(PairingInvitationReviewActivity::class.java, reviewIntent)
                .create()
                .start()
                .resume()
        val activity = controller.get()
        val application = activity.application as ArtemisApplication

        assertTrue(
            activity
                .findViewById<TextView>(R.id.pairing_invitation_host_id)
                .text
                .contains(HOST_UUID),
        )
        assertTrue(
            activity
                .findViewById<TextView>(R.id.pairing_invitation_host_identity)
                .text
                .contains("41:42:43:44:45:46:47:48"),
        )
        assertTrue(
            activity
                .findViewById<TextView>(R.id.pairing_invitation_route)
                .text
                .contains("sunshine.local"),
        )
        assertEquals(
            View.VISIBLE,
            activity.findViewById<EditText>(R.id.pairing_invitation_manual_route).visibility,
        )
        assertTrue(
            activity
                .findViewById<EditText>(R.id.pairing_invitation_manual_route)
                .hint
                .contains("Optional"),
        )

        val state = Bundle()
        controller.saveInstanceState(state)
        assertEquals(setOf("pairing_session_id"), state.keySet())
        val sessionId = state.getString("pairing_session_id")
        assertNotNull(sessionId)
        assertFalse(state.toString().contains("sunshine://"))
        assertFalse(state.toString().contains(original.substringAfter('#')))
        assertSame(application.quicSecurityRuntime, application.quicSecurityRuntime)

        activity.findViewById<Button>(R.id.pairing_invitation_cancel).performClick()
        assertTrue(activity.isFinishing)
        assertNull(
            application.quicSecurityRuntime.getSnapshot(requireNotNull(sessionId)),
        )
        controller.pause().stop().destroy()
    }

    /**
     * Verifies missing host hints require manual input and never substitute URI authority `pair`.
     */
    @Test
    fun missingHintShowsManualRouteInsteadOfAuthority() {
        assumeTrue(BuildConfig.QUIC_TRANSPORT)
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(invitationUri(null)))
        val trampolineController =
            Robolectric
                .buildActivity(PairingInvitationActivity::class.java, intent)
                .create()
                .start()
                .resume()
        val reviewIntent =
            requireNotNull(
                Shadows.shadowOf(trampolineController.get()).nextStartedActivity,
            )
        trampolineController.pause().stop().destroy()
        val controller =
            Robolectric
                .buildActivity(PairingInvitationReviewActivity::class.java, reviewIntent)
                .create()
                .start()
                .resume()
        val activity = controller.get()

        assertEquals(
            View.VISIBLE,
            activity.findViewById<EditText>(R.id.pairing_invitation_manual_route).visibility,
        )
        assertFalse(
            activity
                .findViewById<TextView>(R.id.pairing_invitation_route)
                .text
                .toString()
                .contains("pair ("),
        )
        activity.findViewById<Button>(R.id.pairing_invitation_cancel).performClick()
        controller.pause().stop().destroy()
    }

    /**
     * Verifies a stored fallback remains visible while the review UI offers an explicitly optional
     * manual route override.
     */
    @Test
    fun pairedFallbackShowsOptionalManualOverride() {
        assumeTrue(BuildConfig.QUIC_TRANSPORT)
        val application =
            ApplicationProvider.getApplicationContext<ArtemisApplication>()
        val session = application.quicSecurityRuntime.openInvitation(invitationUri("setup.local"))
        val controller =
            Robolectric
                .buildActivity(
                    PairingInvitationReviewActivity::class.java,
                    PairingReviewContract.sessionIntent(application, session.sessionId),
                ).create()
                .start()
                .resume()
        val activity = controller.get()
        val render =
            PairingInvitationReviewActivity::class.java.getDeclaredMethod(
                "showSnapshot",
                PairingSessionSnapshot::class.java,
            )
        render.isAccessible = true
        render.invoke(
            activity,
            PairingSessionSnapshot(
                session.sessionId,
                HOST_UUID,
                "41:42:43:44:45:46:47:48",
                48000,
                "paired-fallback.example",
                PairingRouteSource.PAIRED_ENDPOINT,
                PairingSessionPhase.REVIEW,
            ),
        )

        assertTrue(
            activity
                .findViewById<TextView>(R.id.pairing_invitation_route)
                .text
                .contains("paired-fallback.example"),
        )
        val manual = activity.findViewById<EditText>(R.id.pairing_invitation_manual_route)
        assertEquals(View.VISIBLE, manual.visibility)
        assertTrue(manual.hint.toString().contains("Optional"))

        activity.findViewById<Button>(R.id.pairing_invitation_cancel).performClick()
        controller.pause().stop().destroy()
    }

    /**
     * Verifies rotation re-subscribes through only the non-sensitive process session identifier.
     */
    @Test
    fun rotationReattachesToExistingRuntimeSession() {
        assumeTrue(BuildConfig.QUIC_TRANSPORT)
        val firstController =
            Robolectric
                .buildActivity(
                    PairingInvitationReviewActivity::class.java,
                    PairingReviewContract.sessionIntent(
                        ApplicationProvider.getApplicationContext<ArtemisApplication>(),
                        (
                            ApplicationProvider
                                .getApplicationContext<ArtemisApplication>()
                                .quicSecurityRuntime
                                .openInvitation(invitationUri("rotate.local"))
                        ).sessionId,
                    ),
                ).create()
                .start()
                .resume()
        val firstActivity = firstController.get()
        val state = Bundle()
        firstController.saveInstanceState(state)
        val sanitizedIntent = firstActivity.intent
        assertNull(sanitizedIntent.data)

        firstController.pause().stop().destroy()
        val secondController =
            Robolectric
                .buildActivity(PairingInvitationReviewActivity::class.java, sanitizedIntent)
                .create(state)
                .start()
                .resume()
        val secondActivity = secondController.get()

        assertTrue(
            secondActivity
                .findViewById<TextView>(R.id.pairing_invitation_route)
                .text
                .toString()
                .contains("rotate.local"),
        )
        assertTrue(
            secondActivity
                .findViewById<Button>(R.id.pairing_invitation_confirm)
                .isEnabled,
        )
        secondActivity.findViewById<Button>(R.id.pairing_invitation_cancel).performClick()
        secondController.pause().stop().destroy()
    }

    /**
     * Verifies a later external launch cannot replace an active review and does not leak its newly
     * parsed runtime session.
     */
    @Test
    fun activeReviewRejectsReplacementInvitation() {
        assumeTrue(BuildConfig.QUIC_TRANSPORT)
        val application =
            ApplicationProvider.getApplicationContext<ArtemisApplication>()
        val runtime = application.quicSecurityRuntime
        val first = runtime.openInvitation(invitationUri("first.local"))
        val controller =
            Robolectric
                .buildActivity(
                    PairingInvitationReviewActivity::class.java,
                    PairingReviewContract.sessionIntent(application, first.sessionId),
                ).create()
                .start()
                .resume()
        val activity = controller.get()

        val replacement = runtime.openInvitation(invitationUri("second.local"))
        controller.newIntent(
            PairingReviewContract.sessionIntent(application, replacement.sessionId),
        )
        assertTrue(
            activity
                .findViewById<TextView>(R.id.pairing_invitation_route)
                .text
                .toString()
                .contains("first.local"),
        )
        assertNotNull(runtime.getSnapshot(first.sessionId))
        assertNull(runtime.getSnapshot(replacement.sessionId))

        controller.newIntent(
            PairingReviewContract.errorIntent(
                application,
                PairingReviewContract.ERROR_INVALID,
            ),
        )
        assertTrue(
            activity
                .findViewById<TextView>(R.id.pairing_invitation_route)
                .text
                .toString()
                .contains("first.local"),
        )
        assertNotNull(runtime.getSnapshot(first.sessionId))

        activity.findViewById<Button>(R.id.pairing_invitation_cancel).performClick()
        controller.pause().stop().destroy()
    }

    /**
     * Verifies Activity recreation restores the saved review and reclaims a different session that
     * arrived in the new launch Intent.
     */
    @Test
    fun recreationRejectsReplacementInvitation() {
        assumeTrue(BuildConfig.QUIC_TRANSPORT)
        val application =
            ApplicationProvider.getApplicationContext<ArtemisApplication>()
        val runtime = application.quicSecurityRuntime
        val restored = runtime.openInvitation(invitationUri("restored.local"))
        val replacement = runtime.openInvitation(invitationUri("replacement.local"))
        val state = Bundle()
        state.putString("pairing_session_id", restored.sessionId)

        val controller =
            Robolectric
                .buildActivity(
                    PairingInvitationReviewActivity::class.java,
                    PairingReviewContract.sessionIntent(application, replacement.sessionId),
                ).create(state)
                .start()
                .resume()
        val activity = controller.get()

        assertTrue(
            activity
                .findViewById<TextView>(R.id.pairing_invitation_route)
                .text
                .toString()
                .contains("restored.local"),
        )
        assertNotNull(runtime.getSnapshot(restored.sessionId))
        assertNull(runtime.getSnapshot(replacement.sessionId))
        activity.findViewById<Button>(R.id.pairing_invitation_cancel).performClick()
        controller.pause().stop().destroy()
    }

    /**
     * Verifies a process-restarted session identifier produces an explicit reopen instruction.
     */
    @Test
    fun missingRestoredSessionRequiresReopeningInvitation() {
        assumeTrue(BuildConfig.QUIC_TRANSPORT)
        val state = Bundle()
        state.putString("pairing_session_id", "missing-process-session")
        val controller =
            Robolectric
                .buildActivity(PairingInvitationReviewActivity::class.java, Intent())
                .create(state)
                .start()
                .resume()
        val activity = controller.get()

        assertTrue(
            activity
                .findViewById<TextView>(R.id.pairing_invitation_status)
                .text
                .toString()
                .contains("Reopen"),
        )
        activity.findViewById<Button>(R.id.pairing_invitation_cancel).performClick()
        controller.pause().stop().destroy()
    }

    /**
     * Verifies acknowledging successful pairing opens the paired QUIC Host control-probe page.
     */
    @Test
    fun successfulPairingDoneOpensPairedQuicHosts() {
        assumeTrue(BuildConfig.QUIC_TRANSPORT)
        val application =
            ApplicationProvider.getApplicationContext<ArtemisApplication>()
        val controller =
            Robolectric
                .buildActivity(
                    PairingInvitationReviewActivity::class.java,
                    PairingReviewContract.errorIntent(
                        application,
                        PairingReviewContract.ERROR_INVALID,
                    ),
                ).create()
                .start()
                .resume()
        val activity = controller.get()
        val showSuccess =
            PairingInvitationReviewActivity::class.java.getDeclaredMethod(
                "showSuccess",
                Boolean::class.javaPrimitiveType,
            )
        showSuccess.isAccessible = true
        showSuccess.invoke(activity, false)

        activity.findViewById<Button>(R.id.pairing_invitation_cancel).performClick()

        val nextIntent = Shadows.shadowOf(activity).nextStartedActivity
        assertEquals(
            PairedQuicHostsActivity::class.java.name,
            nextIntent.component?.className,
        )
        assertTrue(activity.isFinishing)
        controller.pause().stop().destroy()
    }

    /**
     * Verifies only the QUIC flavor resolves the exact VIEW/BROWSABLE protocol prefix.
     */
    @Test
    fun manifestResolvesOnlyExactPairingPrefix() {
        val context = ApplicationProvider.getApplicationContext<android.content.Context>()
        val packageManager = context.packageManager

        val valid =
            Intent(Intent.ACTION_VIEW, Uri.parse(invitationUri("host.local")))
                .addCategory(Intent.CATEGORY_BROWSABLE)
                .setPackage(context.packageName)
        val resolved = packageManager.resolveActivity(valid, 0)
        if (BuildConfig.QUIC_TRANSPORT) {
            assertNotNull(resolved)
            assertEquals(
                PairingInvitationActivity::class.java.name,
                resolved?.activityInfo?.name,
            )
            val reviewInfo =
                packageManager.getActivityInfo(
                    android.content.ComponentName(
                        context,
                        PairingInvitationReviewActivity::class.java,
                    ),
                    0,
                )
            assertFalse(reviewInfo.exported)
            assertEquals(
                android.content.pm.ActivityInfo.LAUNCH_SINGLE_TASK,
                reviewInfo.launchMode,
            )
            assertTrue(reviewInfo.taskAffinity.isNullOrEmpty())
            val pairedHostsInfo =
                packageManager.getActivityInfo(
                    android.content.ComponentName(
                        context,
                        PairedQuicHostsActivity::class.java,
                    ),
                    0,
                )
            assertFalse(pairedHostsInfo.exported)
        } else {
            assertNull(resolved)
        }

        val wrongUris =
            listOf(
                invitationUri("host.local").replace("sunshine://", "https://"),
                invitationUri("host.local").replace("sunshine://pair/", "sunshine://other/"),
                invitationUri("host.local").replace("/v1/", "/v2/"),
                "sunshine://pair/v1",
            )
        for (uri in wrongUris) {
            val wrong =
                Intent(Intent.ACTION_VIEW, Uri.parse(uri))
                    .addCategory(Intent.CATEGORY_BROWSABLE)
                    .setPackage(context.packageName)
            assertNull(packageManager.resolveActivity(wrong, 0))
        }
    }

    private companion object {
        const val HOST_UUID = "01020304-0506-0708-090a-0b0c0d0e0f10"
        val HOST_ID = ByteArray(16) { (it + 1).toByte() }
        val TOKEN_ID = ByteArray(16) { (it + 17).toByte() }
        val SECRET = ByteArray(32) { (it + 33).toByte() }
        val HOST_IDENTITY = ByteArray(32) { (it + 65).toByte() }

        fun invitationUri(hostHint: String?): String {
            val payload = ByteArray(97)
            payload[0] = 1
            System.arraycopy(HOST_ID, 0, payload, 1, HOST_ID.size)
            System.arraycopy(TOKEN_ID, 0, payload, 17, TOKEN_ID.size)
            System.arraycopy(SECRET, 0, payload, 33, SECRET.size)
            System.arraycopy(HOST_IDENTITY, 0, payload, 65, HOST_IDENTITY.size)
            val encodedPayload =
                Base64.getUrlEncoder().withoutPadding().encodeToString(payload)
            val encodedHint =
                hostHint
                    ?.let {
                        "&host=" +
                            Base64
                                .getUrlEncoder()
                                .withoutPadding()
                                .encodeToString(it.toByteArray(StandardCharsets.UTF_8))
                    }.orEmpty()
            return "sunshine://pair/v1/$HOST_UUID?port=47989$encodedHint#$encodedPayload"
        }
    }
}
