package com.limelight

import android.Manifest
import android.app.AlertDialog
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Looper
import android.provider.Settings
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import androidx.lifecycle.ViewModelProvider
import androidx.recyclerview.widget.RecyclerView
import androidx.test.core.app.ApplicationProvider
import com.google.android.material.appbar.MaterialToolbar
import com.google.zxing.client.android.Intents
import com.limelight.databinding.ItemPairedQuicHostBinding
import com.limelight.nvstream.quic.QuicDisplayTarget
import com.limelight.preferences.StreamSettings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowDialog

/**
 * Exercises the paired QUIC Host Activity's explicit Display-selection boundary.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class PairedQuicHostsActivityTest {
    /** Verifies host and display surfaces stay separate and never start a screen implicitly. */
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
            assertTrue(intro.contains("resume your last screen"))
            assertFalse(intro.contains("Desktop"))
            assertEquals(
                View.VISIBLE,
                activity.findViewById<View>(R.id.paired_quic_hosts_title).visibility,
            )

            val render =
                PairedQuicHostsActivity::class.java.getDeclaredMethod(
                    "render",
                    PairedQuicHostsModel::class.java,
                    String::class.java,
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
                "01020304-0506-0708-090a-0b0c0d0e0f10",
            )
            shadowOf(Looper.getMainLooper()).idle()

            val hosts =
                activity.findViewById<RecyclerView>(R.id.paired_quic_hosts_container)
            assertEquals(1, hosts.adapter?.itemCount)
            assertEquals(
                View.GONE,
                activity.findViewById<View>(R.id.pairing_invitation_entry).visibility,
            )
            val hostRow = boundItemView(hosts, 0)
            assertEquals(
                activity.resources.getQuantityString(
                    R.plurals.paired_quic_hosts_screen_count,
                    1,
                    1,
                ),
                hostRow.findViewById<TextView>(R.id.paired_quic_host_state).text.toString(),
            )
            assertFalse(hostRow.toString().contains("01020304"))

            val picker = requireNotNull(ShadowDialog.getLatestDialog())
            val screens =
                picker.findViewById<RecyclerView>(R.id.host_display_picker_screens)
            assertEquals(1, screens.adapter?.itemCount)
            assertTrue(
                picker
                    .findViewById<TextView>(R.id.host_display_picker_status)
                    .text
                    .contains("Select one screen"),
            )
            assertNull(shadowOf(activity).nextStartedActivity)

            val screenRow = boundItemView(screens, 0)
            assertEquals(
                "Desktop",
                screenRow.findViewById<TextView>(R.id.quic_display_name).text.toString(),
            )
            assertTrue(screenRow.isClickable)
            assertNull(shadowOf(activity).nextStartedActivity)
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
                    String::class.java,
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
                "01020304-0506-0708-090a-0b0c0d0e0f10",
            )
            shadowOf(Looper.getMainLooper()).idle()

            val picker = requireNotNull(ShadowDialog.getLatestDialog())
            val choices =
                picker.findViewById<RecyclerView>(R.id.host_display_picker_screens)
            assertEquals(32, choices.adapter?.itemCount)
            assertEquals(
                "Screen 1",
                boundItemView(choices, 0)
                    .findViewById<TextView>(R.id.quic_display_name)
                    .text
                    .toString(),
            )
            assertEquals(
                "Screen 32",
                boundItemView(choices, 31)
                    .findViewById<TextView>(R.id.quic_display_name)
                    .text
                    .toString(),
            )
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
            val host =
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
                )
            var selections = 0
            val rowBinding = ItemPairedQuicHostBinding.inflate(activity.layoutInflater)
            PairedQuicHostAdapter.HostViewHolder(rowBinding) { ++selections }.bind(host)
            val row = rowBinding.root
            assertFalse(row.isEnabled)
            assertEquals(
                activity.getString(R.string.paired_quic_hosts_connecting),
                row.findViewById<TextView>(R.id.paired_quic_host_state).text.toString(),
            )
            assertEquals("Routes · 1", rowBinding.pairedQuicHostRoutes.text.toString())
            row.performClick()
            assertEquals(0, selections)
        } finally {
            controller.pause().stop().destroy()
            val application =
                ApplicationProvider.getApplicationContext<ArtemisApplication>()
            application.quicSecurityRuntime.close()
        }
    }

    /** Verifies a Route-less Host remains manageable while screen selection stays disabled. */
    @Test
    fun routeLessHostKeepsIndependentRouteManagementAction() {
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
            val host =
                PairedQuicHostModel(
                    "01020304-0506-0708-090a-0b0c0d0e0f10",
                    null,
                    null,
                    PairedQuicHostConnectionState.IDLE,
                    PairedQuicHostInfoProbeState.NOT_SENT,
                    null,
                    null,
                    null,
                    null,
                    routeCount = 2,
                    enabledRouteCount = 0,
                )
            var screenSelections = 0
            var routeSelections = 0
            val rowBinding = ItemPairedQuicHostBinding.inflate(activity.layoutInflater)
            PairedQuicHostAdapter
                .HostViewHolder(
                    rowBinding,
                    onRoutesSelected = { ++routeSelections },
                    onHostSelected = { ++screenSelections },
                ).bind(host)

            assertFalse(rowBinding.root.isEnabled)
            assertEquals(
                activity.getString(R.string.paired_quic_hosts_no_enabled_route),
                rowBinding.pairedQuicHostRoute.text.toString(),
            )
            assertEquals("Routes · 2", rowBinding.pairedQuicHostRoutes.text.toString())
            rowBinding.root.performClick()
            rowBinding.pairedQuicHostRoutes.performClick()
            assertEquals(0, screenSelections)
            assertEquals(1, routeSelections)
        } finally {
            controller.pause().stop().destroy()
            val application =
                ApplicationProvider.getApplicationContext<ArtemisApplication>()
            application.quicSecurityRuntime.close()
        }
    }

    /** Verifies unnamed Route-less rows use distinct display-only canonical Host-ID suffixes. */
    @Test
    fun routeLessUnnamedHostsUseDisplayOnlyIdentitySuffix() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val first = routeLessHost("01020304-0506-0708-090a-0b0c0d0e0f10")
        val second = routeLessHost("01020304-0506-0708-090a-0b0c0d0e0f11")

        val firstTitle = PairedQuicHostAdapter.hostTitle(context, first)
        val secondTitle = PairedQuicHostAdapter.hostTitle(context, second)

        assertEquals(
            context.getString(R.string.paired_quic_hosts_unnamed_host_with_suffix, "0d0e0f10"),
            firstTitle,
        )
        assertNotEquals(firstTitle, secondTitle)
        assertNull(first.routeHost)
        assertEquals("01020304-0506-0708-090a-0b0c0d0e0f10", first.hostId)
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
                    .findViewById<MaterialToolbar>(R.id.paired_quic_hosts_toolbar)
                    .menu
                    .performIdentifierAction(R.id.action_stream_settings, 0),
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

    /** Verifies users can reach Android's opt-in physical-shortcut service controls. */
    @Test
    fun launcherOpensAccessibilitySettings() {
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
                    .findViewById<MaterialToolbar>(R.id.paired_quic_hosts_toolbar)
                    .menu
                    .performIdentifierAction(R.id.action_keyboard_accessibility, 0),
            )
            assertEquals(
                Settings.ACTION_ACCESSIBILITY_SETTINGS,
                shadowOf(activity).nextStartedActivity.action,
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

    /** Inflate and bind one RecyclerView item synchronously for view-boundary assertions. */
    @Suppress("UNCHECKED_CAST")
    private fun boundItemView(
        recyclerView: RecyclerView,
        position: Int,
    ): View {
        val adapter =
            requireNotNull(recyclerView.adapter) as RecyclerView.Adapter<RecyclerView.ViewHolder>
        val holder = adapter.createViewHolder(recyclerView, adapter.getItemViewType(position))
        adapter.bindViewHolder(holder, position)
        return holder.itemView
    }

    private fun routeLessHost(hostId: String): PairedQuicHostModel =
        PairedQuicHostModel(
            hostId,
            null,
            null,
            PairedQuicHostConnectionState.IDLE,
            PairedQuicHostInfoProbeState.NOT_SENT,
            null,
            null,
            null,
            null,
            routeCount = 0,
            enabledRouteCount = 0,
        )
}
