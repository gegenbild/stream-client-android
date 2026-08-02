package com.limelight

import android.Manifest
import android.app.AlertDialog
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Looper
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ApplicationProvider
import com.google.zxing.client.android.Intents
import com.limelight.nvstream.quic.QuicDisplayTarget
import com.limelight.preferences.StreamSettings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.Shadows.shadowOf

/**
 * Exercises the paired QUIC Host Activity's explicit Display-selection boundary.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class PairedQuicHostsActivityTest {
    /**
     * Verifies a READY Host presents Displays without implicitly selecting Desktop.
     */
    @Test
    fun readyHostRequiresExplicitDisplaySelection() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val intent = PairedQuicHostsActivity.createIntent(context)
        val controller =
            Robolectric
                .buildActivity(PairedQuicHostsActivity::class.java, intent)
                .create()
                .start()
                .resume()
        try {
            val activity = controller.get()

            assertEquals(
                PairedQuicHostsActivity::class.java.name,
                intent.component?.className,
            )
            val intro =
                activity
                    .findViewById<TextView>(R.id.paired_quic_hosts_intro)
                    .text
                    .toString()
            assertTrue(intro.contains("select the exact screen"))
            assertTrue(intro.contains("never starts Desktop"))
            assertEquals(
                View.VISIBLE,
                activity.findViewById<View>(R.id.paired_quic_hosts_title).visibility,
            )

            val render =
                PairedQuicHostsActivity::class.java.getDeclaredMethod(
                    "render",
                    PairedQuicHostsModel::class.java,
                )
            render.isAccessible = true
            render.invoke(
                activity,
                PairedQuicHostsModel(
                    listOf(
                        PairedQuicHostModel(
                            "01020304-0506-0708-090a-0b0c0d0e0f10",
                            "sunshine.local",
                            47989,
                            PairedQuicHostConnectionState.READY,
                            PairedQuicHostInfoProbeState.ACCEPTED_LOCALLY,
                            41,
                            null,
                            null,
                            null,
                            displayCatalogState =
                                PairedQuicDisplayCatalogState.COMPLETE,
                            displayCatalogCorrelationId = 42,
                            displayCatalogRevision = 7,
                            displays =
                                listOf(
                                    QuicDisplayTarget(
                                        ByteArray(16).also { it[15] = 1 },
                                        "Desktop".toByteArray(),
                                        1920,
                                        1080,
                                        60,
                                        1,
                                        0,
                                        0,
                                        QuicDisplayTarget.FLAG_METADATA_KNOWN or
                                            QuicDisplayTarget.FLAG_PRIMARY,
                                    ),
                                ),
                        ),
                    ),
                    loadFailed = false,
                ),
            )
            val row =
                activity
                    .findViewById<LinearLayout>(R.id.paired_quic_hosts_container)
                    .getChildAt(0)
            val state =
                row
                    .findViewById<TextView>(R.id.paired_quic_host_state)
                    .text
                    .toString()
            val ping =
                row
                    .findViewById<TextView>(R.id.paired_quic_host_ping)
                    .text
                    .toString()
            val displays =
                row
                    .findViewById<TextView>(R.id.paired_quic_host_displays)
                    .text
                    .toString()
            val choices =
                row.findViewById<LinearLayout>(
                    R.id.paired_quic_host_display_choices,
                )
            assertEquals(
                activity.getString(R.string.paired_quic_hosts_state_ready),
                state,
            )
            assertTrue(ping.contains("accepted by the local send queue"))
            assertTrue(ping.contains("waiting for the Host response"))
            assertTrue(displays.contains("1 available"))
            assertTrue(displays.contains("choose one"))
            assertEquals(1, choices.childCount)
            assertTrue((choices.getChildAt(0) as Button).text.contains("Desktop"))
            assertTrue((choices.getChildAt(0) as Button).text.startsWith("Screen 1:"))
            assertFalse((choices.getChildAt(0) as Button).text.contains("Selected"))

            assertTrue(row.performClick())
            assertNull(shadowOf(activity).nextStartedActivity)

            var capturedHostId: String? = null
            var capturedDisplayId = ByteArray(0)
            activity.streamLaunchPreparer = { hostId, displayId ->
                capturedHostId = hostId
                capturedDisplayId = displayId.clone()
                DirectDisplayLaunchTarget(hostId, displayId, 7)
            }
            assertTrue((choices.getChildAt(0) as Button).performClick())

            assertEquals(
                "01020304-0506-0708-090a-0b0c0d0e0f10",
                capturedHostId,
            )
            assertEquals(1, capturedDisplayId.last().toInt())
            val launched = shadowOf(activity).nextStartedActivity
            assertEquals(
                DirectDisplayStreamActivity::class.java.name,
                launched.component?.className,
            )
            assertEquals(3, requireNotNull(launched.extras).keySet().size)
            val launchTarget =
                requireNotNull(
                    DirectDisplayStreamActivity.decodeLaunchTarget(launched),
                )
            assertEquals(capturedHostId, launchTarget.hostId)
            assertEquals(7L, launchTarget.catalogRevision)
            assertEquals(1, launchTarget.copyDisplayId().last().toInt())
        } finally {
            controller.pause().stop().destroy()
            val application =
                ApplicationProvider.getApplicationContext<ArtemisApplication>()
            application.quicSecurityRuntime.close()
        }
    }

    /** Verifies every bounded Display is a distinct choice and only an explicit one is selected. */
    @Test
    fun displayCatalogBuildsOneChoicePerDisplay() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val controller =
            Robolectric
                .buildActivity(
                    PairedQuicHostsActivity::class.java,
                    PairedQuicHostsActivity.createIntent(context),
                ).create()
                .start()
                .resume()
        try {
            val activity = controller.get()
            val displays =
                (1..32).map {
                    QuicDisplayTarget(
                        ByteArray(16).also { id -> id[15] = it.toByte() },
                        "Screen $it".toByteArray(),
                        2560,
                        1440,
                        60,
                        1,
                        (it - 1) * 2560,
                        0,
                        QuicDisplayTarget.FLAG_METADATA_KNOWN,
                    )
                }
            val render =
                PairedQuicHostsActivity::class.java.getDeclaredMethod(
                    "render",
                    PairedQuicHostsModel::class.java,
                )
            render.isAccessible = true
            render.invoke(
                activity,
                PairedQuicHostsModel(
                    listOf(
                        PairedQuicHostModel(
                            "01020304-0506-0708-090a-0b0c0d0e0f10",
                            "sunshine.local",
                            47989,
                            PairedQuicHostConnectionState.READY,
                            PairedQuicHostInfoProbeState.ACCEPTED_LOCALLY,
                            41,
                            null,
                            null,
                            null,
                            displayCatalogState =
                                PairedQuicDisplayCatalogState.COMPLETE,
                            displayCatalogCorrelationId = 42,
                            displayCatalogRevision = 7,
                            displays = displays,
                        ),
                    ),
                    loadFailed = false,
                ),
            )

            val row =
                activity
                    .findViewById<LinearLayout>(R.id.paired_quic_hosts_container)
                    .getChildAt(0)
            val choices =
                row.findViewById<LinearLayout>(
                    R.id.paired_quic_host_display_choices,
            )
            assertEquals(32, choices.childCount)
            assertFalse((choices.getChildAt(0) as Button).text.contains("Selected"))
            assertFalse((choices.getChildAt(31) as Button).text.contains("Selected"))
        } finally {
            controller.pause().stop().destroy()
            val application =
                ApplicationProvider.getApplicationContext<ArtemisApplication>()
            application.quicSecurityRuntime.close()
        }
    }

    /**
     * Verifies installing the row listener cannot re-enable a connection attempt in progress.
     */
    @Test
    fun startingHostRowAndActionRemainDisabled() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val controller =
            Robolectric
                .buildActivity(
                    PairedQuicHostsActivity::class.java,
                    PairedQuicHostsActivity.createIntent(context),
                ).create()
                .start()
                .resume()
        try {
            val activity = controller.get()
            val render =
                PairedQuicHostsActivity::class.java.getDeclaredMethod(
                    "render",
                    PairedQuicHostsModel::class.java,
                )
            render.isAccessible = true
            render.invoke(
                activity,
                PairedQuicHostsModel(
                    listOf(
                        PairedQuicHostModel(
                            "01020304-0506-0708-090a-0b0c0d0e0f10",
                            "sunshine.local",
                            47989,
                            PairedQuicHostConnectionState.STARTING,
                            PairedQuicHostInfoProbeState.NOT_SENT,
                            null,
                            null,
                            null,
                            null,
                        ),
                    ),
                    loadFailed = false,
                ),
            )

            val row =
                activity
                    .findViewById<LinearLayout>(R.id.paired_quic_hosts_container)
                    .getChildAt(0)
            assertFalse(row.isClickable)
            assertFalse(
                row
                    .findViewById<Button>(R.id.paired_quic_host_choose_screen)
                    .isEnabled,
            )
        } finally {
            controller.pause().stop().destroy()
            val application =
                ApplicationProvider.getApplicationContext<ArtemisApplication>()
            application.quicSecurityRuntime.close()
        }
    }

    /** Camera permission is requested only after the explicit QR button action. */
    @Test
    fun qrActionRequestsCameraPermissionOnDemand() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        shadowOf(context.packageManager).setSystemFeature(PackageManager.FEATURE_CAMERA_ANY, true)
        val application = ApplicationProvider.getApplicationContext<ArtemisApplication>()
        shadowOf(application).denyPermissions(Manifest.permission.CAMERA)
        val controller =
            Robolectric
                .buildActivity(
                    PairedQuicHostsActivity::class.java,
                    PairedQuicHostsActivity.createIntent(context),
                ).create()
                .start()
                .resume()
        try {
            val activity = controller.get()
            var permissionRequests = 0
            var scannerLaunches = 0
            activity.cameraPermissionRequester = {
                ++permissionRequests
            }
            activity.pairingQrScannerLauncher = {
                ++scannerLaunches
            }

            assertEquals(0, permissionRequests)
            assertEquals(0, scannerLaunches)
            assertTrue(
                activity
                    .findViewById<Button>(R.id.pairing_invitation_scan_qr)
                    .performClick(),
            )
            assertEquals(1, permissionRequests)
            assertEquals(0, scannerLaunches)

            activity.onCameraPermissionResult(false)
            val status =
                activity.findViewById<TextView>(R.id.pairing_invitation_entry_status)
            assertEquals(View.VISIBLE, status.visibility)
            assertTrue(status.text.contains("Camera access was not granted"))
        } finally {
            controller.pause().stop().destroy()
            application.quicSecurityRuntime.close()
        }
    }

    /** A granted camera action launches the QR-only scanner without another permission request. */
    @Test
    fun grantedQrActionLaunchesScannerDirectly() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        shadowOf(context.packageManager).setSystemFeature(PackageManager.FEATURE_CAMERA_ANY, true)
        val application = ApplicationProvider.getApplicationContext<ArtemisApplication>()
        shadowOf(application).grantPermissions(Manifest.permission.CAMERA)
        val controller =
            Robolectric
                .buildActivity(
                    PairedQuicHostsActivity::class.java,
                    PairedQuicHostsActivity.createIntent(context),
                ).create()
                .start()
                .resume()
        try {
            val activity = controller.get()
            var permissionRequests = 0
            var scannerLaunches = 0
            activity.cameraPermissionRequester = {
                ++permissionRequests
            }
            activity.pairingQrScannerLauncher = {
                ++scannerLaunches
            }

            activity.findViewById<Button>(R.id.pairing_invitation_scan_qr).performClick()

            assertEquals(0, permissionRequests)
            assertEquals(1, scannerLaunches)
        } finally {
            controller.pause().stop().destroy()
            application.quicSecurityRuntime.close()
        }
    }

    /** The scanner contract is QR-only, silent, non-recording, and app-owned. */
    @Test
    fun qrContractTargetsSecureAppScanner() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val controller =
            Robolectric
                .buildActivity(
                    PairedQuicHostsActivity::class.java,
                    PairedQuicHostsActivity.createIntent(context),
                ).create()
                .start()
                .resume()
        try {
            val activity = controller.get()
            val scanIntent =
                SecurePairingScanContract().createIntent(
                    activity,
                    activity.pairingQrScanOptions(),
                )

            assertEquals(
                SecurePairingCaptureActivity::class.java.name,
                scanIntent.component?.className,
            )
            assertEquals(
                "QR_CODE",
                scanIntent.getStringExtra(Intents.Scan.FORMATS),
            )
            assertFalse(scanIntent.getBooleanExtra(Intents.Scan.BEEP_ENABLED, true))
            assertFalse(
                scanIntent.getBooleanExtra(
                    Intents.Scan.BARCODE_IMAGE_ENABLED,
                    true,
                ),
            )
            assertFalse(scanIntent.getBooleanExtra(Intents.Scan.ORIENTATION_LOCKED, true))
        } finally {
            controller.pause().stop().destroy()
            val application =
                ApplicationProvider.getApplicationContext<ArtemisApplication>()
            application.quicSecurityRuntime.close()
        }
    }

    /** Devices without a camera receive an explicit paste fallback without a permission prompt. */
    @Test
    fun cameraLessDeviceShowsPasteFallback() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        shadowOf(context.packageManager).setSystemFeature(PackageManager.FEATURE_CAMERA_ANY, false)
        val controller =
            Robolectric
                .buildActivity(
                    PairedQuicHostsActivity::class.java,
                    PairedQuicHostsActivity.createIntent(context),
                ).create()
                .start()
                .resume()
        try {
            val activity = controller.get()
            var permissionRequests = 0
            activity.cameraPermissionRequester = {
                ++permissionRequests
            }

            activity.findViewById<Button>(R.id.pairing_invitation_scan_qr).performClick()

            assertEquals(0, permissionRequests)
            val status =
                activity.findViewById<TextView>(R.id.pairing_invitation_entry_status)
            assertEquals(View.VISIBLE, status.visibility)
            assertTrue(status.text.contains("no available camera"))
        } finally {
            controller.pause().stop().destroy()
            val application =
                ApplicationProvider.getApplicationContext<ArtemisApplication>()
            application.quicSecurityRuntime.close()
        }
    }

    /** Scanner cancellation is explicit and never invokes the invitation parser. */
    @Test
    fun cancelledQrScanDoesNotOpenInvitation() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val controller =
            Robolectric
                .buildActivity(
                    PairedQuicHostsActivity::class.java,
                    PairedQuicHostsActivity.createIntent(context),
                ).create()
                .start()
                .resume()
        try {
            val activity = controller.get()
            var intakeCalls = 0
            activity.pairingInvitationIntake = {
                ++intakeCalls
                PairingInvitationIntakeResult.Invalid
            }

            activity.onPairingQrScanResult(SecurePairingScanResult.Cancelled)

            assertEquals(0, intakeCalls)
            val status =
                activity.findViewById<TextView>(R.id.pairing_invitation_entry_status)
            assertTrue(status.text.contains("cancelled"))
            assertNull(shadowOf(activity).nextStartedActivity)
        } finally {
            controller.pause().stop().destroy()
            val application =
                ApplicationProvider.getApplicationContext<ArtemisApplication>()
            application.quicSecurityRuntime.close()
        }
    }

    /** Sanitized invalid and unavailable scan outcomes present distinct actionable feedback. */
    @Test
    fun rejectedQrOutcomesRemainDistinct() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val controller =
            Robolectric
                .buildActivity(
                    PairedQuicHostsActivity::class.java,
                    PairedQuicHostsActivity.createIntent(context),
                ).create()
                .start()
                .resume()
        try {
            val activity = controller.get()
            val status =
                activity.findViewById<TextView>(R.id.pairing_invitation_entry_status)

            activity.onPairingQrScanResult(SecurePairingScanResult.Invalid)
            assertTrue(status.text.contains("sunshine://pair/v1"))

            activity.onPairingQrScanResult(SecurePairingScanResult.Unavailable)
            assertTrue(status.text.contains("cannot open"))
            assertNull(shadowOf(activity).nextStartedActivity)
        } finally {
            controller.pause().stop().destroy()
            val application =
                ApplicationProvider.getApplicationContext<ArtemisApplication>()
            application.quicSecurityRuntime.close()
        }
    }

    /** Legacy pasted payloads reach strict shared intake unchanged and fail without navigation. */
    @Test
    fun legacyPinPasteIsRejectedBySharedInvitationIntake() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val controller =
            Robolectric
                .buildActivity(
                    PairedQuicHostsActivity::class.java,
                    PairedQuicHostsActivity.createIntent(context),
                ).create()
                .start()
                .resume()
        try {
            val activity = controller.get()
            val legacy = "moonlight://pair?host=legacy.local&pin=1234"

            activity.submitPairingInvitation(legacy)

            val status =
                activity.findViewById<TextView>(R.id.pairing_invitation_entry_status)
            assertTrue(status.text.contains("sunshine://pair/v1"))
            assertNull(shadowOf(activity).nextStartedActivity)
        } finally {
            controller.pause().stop().destroy()
            val application =
                ApplicationProvider.getApplicationContext<ArtemisApplication>()
            application.quicSecurityRuntime.close()
        }
    }

    /** An accepted scan launches only the existing sanitized review-session contract. */
    @Test
    fun acceptedQrStartsExistingReviewFlow() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val controller =
            Robolectric
                .buildActivity(
                    PairedQuicHostsActivity::class.java,
                    PairedQuicHostsActivity.createIntent(context),
                ).create()
                .start()
                .resume()
        try {
            val activity = controller.get()
            activity.onPairingQrScanResult(
                SecurePairingScanResult.Review("review-session-9"),
            )

            val reviewIntent = shadowOf(activity).nextStartedActivity
            assertEquals(
                PairingInvitationReviewActivity::class.java.name,
                reviewIntent.component?.className,
            )
            assertEquals(PairingReviewContract.ACTION_REVIEW, reviewIntent.action)
            assertEquals(
                setOf(PairingReviewContract.EXTRA_SESSION_ID),
                reviewIntent.extras?.keySet(),
            )
            assertEquals(
                "review-session-9",
                reviewIntent.getStringExtra(PairingReviewContract.EXTRA_SESSION_ID),
            )
            assertNull(reviewIntent.data)
            assertFalse(reviewIntent.toString().contains("sunshine://"))
        } finally {
            controller.pause().stop().destroy()
            val application =
                ApplicationProvider.getApplicationContext<ArtemisApplication>()
            application.quicSecurityRuntime.close()
        }
    }

    /** Pasted text is an explicit fallback and is cleared before reaching shared intake. */
    @Test
    fun pasteFallbackClearsBearerAndUsesSharedIntake() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val controller =
            Robolectric
                .buildActivity(
                    PairedQuicHostsActivity::class.java,
                    PairedQuicHostsActivity.createIntent(context),
                ).create()
                .start()
                .resume()
        try {
            val activity = controller.get()
            var received: String? = null
            activity.pairingInvitationIntake = {
                received = it
                PairingInvitationIntakeResult.Invalid
            }
            activity.findViewById<Button>(R.id.pairing_invitation_paste).performClick()
            shadowOf(Looper.getMainLooper()).idle()
            val dialog = requireNotNull(activity.activePasteInvitationDialog)
            val input =
                requireNotNull(
                    dialog.findViewById<EditText>(R.id.pairing_invitation_paste_input),
                )
            val pasted = "sunshine://pair/v1/pasted-bearer"
            input.setText(pasted)

            dialog.getButton(AlertDialog.BUTTON_POSITIVE).performClick()

            assertEquals(pasted, received)
            assertEquals(0, input.text.length)
            assertFalse(dialog.isShowing)
        } finally {
            controller.pause().stop().destroy()
            val application =
                ApplicationProvider.getApplicationContext<ArtemisApplication>()
            application.quicSecurityRuntime.close()
        }
    }

    /** Configuration replacement dismisses and clears an Activity-owned pasted bearer field. */
    @Test
    fun recreationClearsOpenPasteDialog() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val controller =
            Robolectric
                .buildActivity(
                    PairedQuicHostsActivity::class.java,
                    PairedQuicHostsActivity.createIntent(context),
                ).create()
                .start()
                .resume()
        try {
            val firstActivity = controller.get()
            firstActivity.findViewById<Button>(R.id.pairing_invitation_paste).performClick()
            shadowOf(Looper.getMainLooper()).idle()
            val oldDialog = requireNotNull(firstActivity.activePasteInvitationDialog)
            val oldInput =
                requireNotNull(
                    oldDialog.findViewById<EditText>(R.id.pairing_invitation_paste_input),
                )
            oldInput.setText("sunshine://pair/v1/rotation-bearer")

            controller.recreate()

            assertEquals(0, oldInput.text.length)
            assertFalse(oldDialog.isShowing)
            assertNull(controller.get().activePasteInvitationDialog)
        } finally {
            controller.pause().stop().destroy()
            val application =
                ApplicationProvider.getApplicationContext<ArtemisApplication>()
            application.quicSecurityRuntime.close()
        }
    }

    /** Non-sensitive scan feedback survives replacement without retaining QR contents. */
    @Test
    fun recreationRetainsOnlyScanDisposition() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val controller =
            Robolectric
                .buildActivity(
                    PairedQuicHostsActivity::class.java,
                    PairedQuicHostsActivity.createIntent(context),
                ).create()
                .start()
                .resume()
        try {
            controller
                .get()
                .onPairingQrScanResult(SecurePairingScanResult.Cancelled)

            controller.recreate()

            val replacement = controller.get()
            val status =
                replacement.findViewById<TextView>(R.id.pairing_invitation_entry_status)
            assertEquals(View.VISIBLE, status.visibility)
            assertTrue(status.text.contains("cancelled"))
        } finally {
            controller.pause().stop().destroy()
            val application =
                ApplicationProvider.getApplicationContext<ArtemisApplication>()
            application.quicSecurityRuntime.close()
        }
    }

    /** Verifies the screen picker is the single exported product launcher. */
    @Test
    fun manifestMakesScreenPickerTheOnlyLauncher() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val launcherIntent =
            Intent(Intent.ACTION_MAIN)
                .addCategory(Intent.CATEGORY_LAUNCHER)
                .setPackage(context.packageName)
        val launchers = context.packageManager.queryIntentActivities(launcherIntent, 0)

        assertEquals(1, launchers.size)
        val info = launchers.single().activityInfo
        assertTrue(info.exported)
        assertEquals(PairedQuicHostsActivity::class.java.name, info.name)
        assertEquals(
            context.getString(R.string.app_label),
            info.loadLabel(context.packageManager).toString(),
        )
    }

    /** Verifies the product manifest exposes only pairing and launch, without legacy permissions. */
    @Test
    fun manifestKeepsTheSingleProductBoundary() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val packageManager = context.packageManager
        val packageInfo =
            packageManager.getPackageInfo(
                context.packageName,
                PackageManager.GET_ACTIVITIES or PackageManager.GET_PERMISSIONS,
            )
        val exportedActivities =
            packageInfo.activities
                .orEmpty()
                .filter { it.exported }
                .map { it.name }
                .toSet()
        assertEquals(
            setOf(
                PairedQuicHostsActivity::class.java.name,
                PairingInvitationActivity::class.java.name,
            ),
            exportedActivities,
        )

        val requestedPermissions = packageInfo.requestedPermissions.orEmpty().toSet()
        val legacyPermissions =
            setOf(
                android.Manifest.permission.READ_EXTERNAL_STORAGE,
                android.Manifest.permission.READ_PHONE_STATE,
                android.Manifest.permission.WRITE_EXTERNAL_STORAGE,
            )
        assertTrue(requestedPermissions.intersect(legacyPermissions).isEmpty())
        assertEquals(
            context.getString(R.string.app_label),
            context.applicationInfo.loadLabel(packageManager).toString(),
        )
    }

    /** Verifies the single-product launcher keeps stream preferences reachable. */
    @Test
    fun launcherOpensStreamingSettings() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val controller =
            Robolectric
                .buildActivity(
                    PairedQuicHostsActivity::class.java,
                    PairedQuicHostsActivity.createIntent(context),
                ).create()
                .start()
                .resume()
        try {
            val activity = controller.get()
            assertTrue(
                activity
                    .findViewById<Button>(R.id.paired_quic_hosts_settings)
                    .performClick(),
            )
            assertEquals(
                StreamSettings::class.java.name,
                shadowOf(activity).nextStartedActivity.component?.className,
            )
        } finally {
            controller.pause().stop().destroy()
            val application =
                ApplicationProvider.getApplicationContext<ArtemisApplication>()
            application.quicSecurityRuntime.close()
        }
    }

    /** Verifies configuration replacement retains state ownership but creates a fresh view tree. */
    @Test
    fun configurationChangeRetainsViewModelAndReplacesActivityViews() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val controller =
            Robolectric
                .buildActivity(
                    PairedQuicHostsActivity::class.java,
                    PairedQuicHostsActivity.createIntent(context),
                ).create()
                .start()
                .resume()
        try {
            val firstActivity = controller.get()
            val firstOwner =
                ViewModelProvider(firstActivity)[PairedQuicHostsViewModel::class.java]
            val firstModel = firstOwner.models.value
            val firstContainer =
                firstActivity.findViewById<View>(R.id.paired_quic_hosts_container)

            controller.recreate()

            val replacementActivity = controller.get()
            val replacementOwner =
                ViewModelProvider(replacementActivity)[PairedQuicHostsViewModel::class.java]
            val replacementContainer =
                replacementActivity.findViewById<View>(R.id.paired_quic_hosts_container)
            assertNotSame(firstActivity, replacementActivity)
            assertSame(firstOwner, replacementOwner)
            assertEquals(firstModel, replacementOwner.models.value)
            assertNotSame(firstContainer, replacementContainer)
        } finally {
            controller.pause().stop().destroy()
            val application =
                ApplicationProvider.getApplicationContext<ArtemisApplication>()
            application.quicSecurityRuntime.close()
        }
    }
}
