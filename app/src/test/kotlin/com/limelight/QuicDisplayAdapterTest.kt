package com.limelight

import android.content.Context
import android.view.ContextThemeWrapper
import android.view.LayoutInflater
import android.view.View
import androidx.test.core.app.ApplicationProvider
import com.limelight.databinding.ItemQuicDisplayBinding
import com.limelight.nvstream.quic.QuicDisplayTarget
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** Exercises display-card presentation and its explicit-only launch action. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class QuicDisplayAdapterTest {
    /** A display is presentation-only until its exact card receives an explicit click. */
    @Test
    fun displayCardRendersMetadataAndInvokesOnlyOnClick() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val display =
            QuicDisplayTarget(
                ByteArray(QuicDisplayTarget.DISPLAY_ID_BYTES).also { it[15] = 7 },
                "Studio Display".toByteArray(),
                2560,
                1440,
                120,
                1,
                0,
                0,
                QuicDisplayTarget.FLAG_METADATA_KNOWN or
                    QuicDisplayTarget.FLAG_PRIMARY,
            )
        var selected: QuicDisplayTarget? = null
        val themedContext = ContextThemeWrapper(context, R.style.AppTheme)
        val binding =
            ItemQuicDisplayBinding.inflate(LayoutInflater.from(themedContext))
        QuicDisplayAdapter.DisplayViewHolder(binding) { selected = it }.bind(display)

        assertNull(selected)
        assertEquals("Studio Display", binding.quicDisplayName.text.toString())
        assertTrue(binding.quicDisplayDetails.text.contains("2560 × 1440"))
        assertEquals(View.VISIBLE, binding.quicDisplayPrimary.visibility)
        assertTrue(binding.root.contentDescription.contains("Start streaming this screen"))

        assertTrue(binding.root.performClick())
        assertSame(display, selected)
    }
}
