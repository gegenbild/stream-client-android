package com.limelight

import android.content.ComponentName
import android.content.Context
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.test.core.app.ApplicationProvider
import com.limelight.nvstream.quic.QuicDisplayTarget
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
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
        assumeTrue(BuildConfig.QUIC_TRANSPORT)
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
            assertTrue(state.contains("READY"))
            assertTrue(state.contains("Choose a screen"))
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
        assumeTrue(BuildConfig.QUIC_TRANSPORT)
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
        assumeTrue(BuildConfig.QUIC_TRANSPORT)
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
                    .findViewById<Button>(R.id.paired_quic_host_test_connection)
                    .isEnabled,
            )
        } finally {
            controller.pause().stop().destroy()
            val application =
                ApplicationProvider.getApplicationContext<ArtemisApplication>()
            application.quicSecurityRuntime.close()
        }
    }

    /**
     * Verifies the page is an internal-only Activity in the QUIC product flavor.
     */
    @Test
    fun manifestKeepsPairedHostPageInternal() {
        assumeTrue(BuildConfig.QUIC_TRANSPORT)
        val context = ApplicationProvider.getApplicationContext<Context>()
        val info =
            context.packageManager.getActivityInfo(
                ComponentName(context, PairedQuicHostsActivity::class.java),
                0,
            )

        assertFalse(info.exported)
        assertEquals(
            context.getString(R.string.paired_quic_hosts_title),
            info.loadLabel(context.packageManager).toString(),
        )
    }
}
