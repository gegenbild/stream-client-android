package com.limelight

import android.view.ContextThemeWrapper
import android.view.LayoutInflater
import androidx.test.core.app.ApplicationProvider
import com.limelight.databinding.ItemPairedHostRouteBinding
import com.limelight.nvstream.quic.HostRouteLocatorKind
import com.limelight.nvstream.quic.HostRouteSource
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/** Exercises Route card formatting and every independent row action. */
@RunWith(RobolectricTestRunner::class)
class PairedHostRouteAdapterTest {
    /** Verifies IPv6 formatting, typed metadata, READY history, and action ownership. */
    @Test
    fun routeCardRendersMetadataAndDispatchesExactActions() {
        val context =
            ContextThemeWrapper(
                ApplicationProvider.getApplicationContext(),
                R.style.AppTheme,
            )
        val binding =
            ItemPairedHostRouteBinding.inflate(LayoutInflater.from(context))
        val enabledChanges = mutableListOf<Boolean>()
        val moves = mutableListOf<PairedHostRouteMove>()
        var edits = 0
        var deletes = 0
        val route =
            PairedHostRouteModel(
                routeId = 8,
                address = "2001:db8::8",
                locatorKind = HostRouteLocatorKind.IPV6,
                port = 62_000,
                enabled = true,
                priority = 1,
                label = "Public IPv6",
                source = HostRouteSource.MANUAL,
                lastReadyAtEpochMillis = 1_700_000_000_000,
                readySequence = 1,
                coordinateGeneration = 1,
                editRevision = 1,
            )
        val holder =
            PairedHostRouteAdapter.RouteViewHolder(
                binding,
                { _, enabled -> enabledChanges += enabled },
                { _, move -> moves += move },
                { ++edits },
                { ++deletes },
            )

        holder.bind(route, routeCount = 3)

        assertEquals("Public IPv6", binding.pairedHostRouteLabel.text.toString())
        assertEquals("[2001:db8::8]:62000", binding.pairedHostRouteAddress.text.toString())
        assertTrue(binding.pairedHostRouteMetadata.text.contains("IPv6"))
        assertTrue(binding.pairedHostRouteMetadata.text.contains("manual"))
        assertTrue(binding.pairedHostRouteLastReady.text.startsWith("Last authenticated:"))
        assertTrue(binding.pairedHostRouteMoveUp.isEnabled)
        assertTrue(binding.pairedHostRouteMoveDown.isEnabled)

        binding.pairedHostRouteEnabled.performClick()
        binding.pairedHostRouteMoveUp.performClick()
        binding.pairedHostRouteMoveDown.performClick()
        binding.pairedHostRouteEdit.performClick()
        binding.pairedHostRouteDelete.performClick()

        assertEquals(listOf(false), enabledChanges)
        assertEquals(listOf(PairedHostRouteMove.UP, PairedHostRouteMove.DOWN), moves)
        assertEquals(1, edits)
        assertEquals(1, deletes)
    }

    /** Verifies unlabeled boundary Routes use a stable fallback and disable impossible moves. */
    @Test
    fun boundaryRouteUsesFallbackLabelAndDisablesMoves() {
        val context =
            ContextThemeWrapper(
                ApplicationProvider.getApplicationContext(),
                R.style.AppTheme,
            )
        val binding = ItemPairedHostRouteBinding.inflate(LayoutInflater.from(context))
        val route =
            PairedHostRouteModel(
                1,
                "host.example",
                HostRouteLocatorKind.DNS,
                47_989,
                enabled = false,
                priority = 0,
                label = null,
                source = HostRouteSource.PAIRING,
                lastReadyAtEpochMillis = null,
                readySequence = null,
                coordinateGeneration = 1,
                editRevision = 1,
            )
        val holder =
            PairedHostRouteAdapter.RouteViewHolder(
                binding,
                { _, _ -> },
                { _, _ -> },
                {},
                {},
            )

        holder.bind(route, routeCount = 1)

        assertEquals("Route 1", binding.pairedHostRouteLabel.text.toString())
        assertEquals("host.example:47989", binding.pairedHostRouteAddress.text.toString())
        assertEquals("Disabled", binding.pairedHostRouteEnabled.text.toString())
        assertEquals("Not authenticated on this route yet", binding.pairedHostRouteLastReady.text)
        assertFalse(binding.pairedHostRouteMoveUp.isEnabled)
        assertFalse(binding.pairedHostRouteMoveDown.isEnabled)
    }
}
