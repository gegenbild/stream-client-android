package com.limelight

import android.content.ComponentName
import android.content.Context
import android.view.View
import android.widget.LinearLayout
import android.widget.TextView
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Exercises the paired QUIC Host Activity's truthful product boundary and manifest exposure.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class PairedQuicHostsActivityTest {
    /**
     * Verifies the page explicitly distinguishes a READY control probe from media streaming.
     */
    @Test
    fun pageExplainsControlProbeIsNotMediaStreaming() {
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
            assertTrue(intro.contains("control channel"))
            assertTrue(intro.contains("media streaming is not connected"))
            assertTrue(intro.contains("only after the correlated response"))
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
            assertTrue(state.contains("READY"))
            assertTrue(state.contains("Media streaming is not connected"))
            assertTrue(ping.contains("accepted by the local send queue"))
            assertTrue(ping.contains("waiting for the Host response"))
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
