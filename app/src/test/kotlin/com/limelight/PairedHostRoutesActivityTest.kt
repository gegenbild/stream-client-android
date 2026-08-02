package com.limelight

import android.app.AlertDialog
import android.content.ComponentName
import android.content.Context
import android.os.Looper
import android.view.View
import android.widget.LinearLayout
import androidx.core.widget.NestedScrollView
import androidx.test.core.app.ApplicationProvider
import com.limelight.databinding.DialogPairedHostRouteBinding
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf

/** Exercises Route management launch, manifest isolation, and inline form validation. */
@RunWith(RobolectricTestRunner::class)
class PairedHostRoutesActivityTest {
    /** Verifies the launch intent is explicit and its destination cannot be invoked externally. */
    @Test
    fun createIntentTargetsNonExportedRouteManager() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val intent = PairedHostRoutesActivity.createIntent(context, HOST_ID, "Sunshine")

        assertEquals(PairedHostRoutesActivity::class.java.name, intent.component?.className)
        val info =
            context.packageManager.getActivityInfo(
                ComponentName(context, PairedHostRoutesActivity::class.java),
                0,
            )
        assertFalse(info.exported)
    }

    /** Verifies missing internal Host identity context fails closed before runtime attachment. */
    @Test
    fun missingLaunchContextFinishesImmediately() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val activity =
            Robolectric
                .buildActivity(
                    PairedHostRoutesActivity::class.java,
                    android.content.Intent(context, PairedHostRoutesActivity::class.java),
                ).create()
                .get()

        assertTrue(activity.isFinishing)
    }

    /** Verifies a maximum-length legal DNS fallback cannot block Route management. */
    @Test
    fun maximumLengthDnsTitleRemainsValidLaunchContext() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val title =
            listOf(
                "a".repeat(63),
                "b".repeat(63),
                "c".repeat(63),
                "d".repeat(61),
            ).joinToString(".")
        assertEquals(253, title.length)
        val controller =
            Robolectric
                .buildActivity(
                    PairedHostRoutesActivity::class.java,
                    PairedHostRoutesActivity.createIntent(context, HOST_ID, title),
                ).create()
        try {
            val activity = controller.get()
            assertFalse(activity.isFinishing)
            assertEquals(
                title,
                activity
                    .findViewById<com.google.android.material.appbar.MaterialToolbar>(
                        R.id.paired_host_routes_toolbar,
                    ).subtitle,
            )
        } finally {
            controller.destroy()
            ApplicationProvider
                .getApplicationContext<ArtemisApplication>()
                .quicSecurityRuntime
                .close()
        }
    }

    /**
     * Verifies the add form is wholly scrollable and presents every independently editable field.
     */
    @Test
    fun addDialogPresentsCompleteRouteDraft() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val controller =
            Robolectric
                .buildActivity(
                    PairedHostRoutesActivity::class.java,
                    PairedHostRoutesActivity.createIntent(context, HOST_ID, "Sunshine"),
                ).create()
                .start()
                .resume()
                .visible()
        try {
            val activity = controller.get()
            activity
                .findViewById<com.google.android.material.appbar.MaterialToolbar>(
                    R.id.paired_host_routes_toolbar,
                ).menu
                .performIdentifierAction(R.id.action_add_host_route, 0)
            shadowOf(Looper.getMainLooper()).idle()
            val dialog = requireNotNull(activity.activeEditor)
            val root = dialog.requireViewById<View>(R.id.paired_host_route_form)
            val form = DialogPairedHostRouteBinding.bind(root)
            assertTrue(root is NestedScrollView)
            assertEquals(1, form.root.childCount)
            assertEquals(LinearLayout.VERTICAL, (form.root.getChildAt(0) as LinearLayout).orientation)
            form.pairedHostRouteAddressInput.setText("fe80::1")
            form.pairedHostRoutePortInput.setText("0")
            form.pairedHostRouteLabelInput.setText("Tunnel")

            assertEquals("fe80::1", form.pairedHostRouteAddressInput.text?.toString())
            assertEquals("0", form.pairedHostRoutePortInput.text?.toString())
            assertEquals("Tunnel", form.pairedHostRouteLabelInput.text?.toString())
            assertTrue(form.pairedHostRouteEnabledInput.isChecked)
        } finally {
            controller.pause().stop().destroy()
            ApplicationProvider
                .getApplicationContext<ArtemisApplication>()
                .quicSecurityRuntime
                .close()
        }
    }

    /** Verifies invalid fields receive focus in address, port, then label scroll order. */
    @Test
    fun invalidFormFocusesFirstErrorInScrollOrder() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val controller =
            Robolectric
                .buildActivity(
                    PairedHostRoutesActivity::class.java,
                    PairedHostRoutesActivity.createIntent(context, HOST_ID, "Sunshine"),
                ).create()
                .start()
                .resume()
                .visible()
        try {
            val activity = controller.get()
            activity
                .findViewById<com.google.android.material.appbar.MaterialToolbar>(
                    R.id.paired_host_routes_toolbar,
                ).menu
                .performIdentifierAction(R.id.action_add_host_route, 0)
            val dialog = requireNotNull(activity.activeEditor)
            val form = DialogPairedHostRouteBinding.bind(dialog.requireViewById(R.id.paired_host_route_form))
            val save = dialog.getButton(AlertDialog.BUTTON_POSITIVE)

            form.pairedHostRouteAddressInput.setText("fe80::1")
            form.pairedHostRoutePortInput.setText("0")
            form.pairedHostRouteLabelInput.setText("bad\nlabel")
            save.performClick()
            shadowOf(Looper.getMainLooper()).idle()
            assertTrue(
                "error=${form.pairedHostRouteAddressLayout.error} focus=${dialog.currentFocus?.id} " +
                    "focusable=${form.pairedHostRouteAddressInput.isFocusable} " +
                    "touch=${form.pairedHostRouteAddressInput.isFocusableInTouchMode} " +
                    "shown=${form.pairedHostRouteAddressInput.isShown}",
                form.pairedHostRouteAddressInput.hasFocus(),
            )

            form.pairedHostRouteAddressInput.setText("host.example")
            save.performClick()
            shadowOf(Looper.getMainLooper()).idle()
            assertTrue(form.pairedHostRoutePortInput.hasFocus())

            form.pairedHostRoutePortInput.setText("47989")
            save.performClick()
            shadowOf(Looper.getMainLooper()).idle()
            assertTrue(form.pairedHostRouteLabelInput.hasFocus())
            assertTrue(dialog.isShowing)
        } finally {
            controller.pause().stop().destroy()
            ApplicationProvider
                .getApplicationContext<ArtemisApplication>()
                .quicSecurityRuntime
                .close()
        }
    }

    private companion object {
        const val HOST_ID = "00112233-4455-6677-0123-456701234567"
    }
}
