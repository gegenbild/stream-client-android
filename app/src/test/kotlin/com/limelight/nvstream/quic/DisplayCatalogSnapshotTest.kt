package com.limelight.nvstream.quic

import java.util.Arrays
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Exercises the JNI-facing immutable Display Catalog values without loading native code.
 */
class DisplayCatalogSnapshotTest {
    /** Verifies opaque IDs and canonical labels are defensively retained with value semantics. */
    @Test
    fun displayDefensivelyRetainsCanonicalFields() {
        val displayId = displayId(1)
        val label = "Studio Display 🖥".toByteArray()
        val display =
            QuicDisplayTarget(
                displayId,
                label,
                3840,
                2160,
                120_000,
                1_001,
                -1920,
                0,
                QuicDisplayTarget.FLAG_PRIMARY or
                    QuicDisplayTarget.FLAG_HDR_ENABLED or
                    QuicDisplayTarget.FLAG_METADATA_KNOWN,
            )

        displayId.fill(0)
        label.fill(0)

        assertArrayEquals(displayId(1), display.copyDisplayId())
        display.copyDisplayId().fill(7)
        assertArrayEquals(displayId(1), display.copyDisplayId())
        assertEquals("Studio Display 🖥", display.label)
        assertEquals(3840L, display.width)
        assertEquals(2160L, display.height)
        assertEquals(120_000L, display.refreshRateNumerator)
        assertEquals(1_001L, display.refreshRateDenominator)
        assertEquals(-1920, display.originX)
        assertTrue(display.metadataKnown)
        assertTrue(display.primary)
        assertTrue(display.hdrEnabled)

        val same =
            knownDisplay(
                idFirstByte = 1,
                label = "Studio Display 🖥",
                width = 3840,
                height = 2160,
                refreshNumerator = 120_000,
                refreshDenominator = 1_001,
                originX = -1920,
                flags =
                    QuicDisplayTarget.FLAG_PRIMARY or
                        QuicDisplayTarget.FLAG_HDR_ENABLED or
                        QuicDisplayTarget.FLAG_METADATA_KNOWN,
            )
        assertEquals(display, same)
        assertEquals(display.hashCode(), same.hashCode())
        assertNotEquals(display, knownDisplay(2, "Studio Display 🖥"))
        assertTrue(display.toString().contains("Studio Display"))
        assertFalse(display.toString().contains(Arrays.toString(displayId(1))))
    }

    /** Verifies every malformed opaque ID, label, numeric field, and flag combination fails. */
    @Test
    fun displayRejectsNoncanonicalFields() {
        assertThrows(IllegalArgumentException::class.java) {
            unknownDisplay(ByteArray(15), "Unknown")
        }
        assertThrows(IllegalArgumentException::class.java) {
            unknownDisplay(ByteArray(16), "Unknown")
        }
        assertThrows(IllegalArgumentException::class.java) {
            unknownDisplay(displayId(1), "")
        }
        assertThrows(IllegalArgumentException::class.java) {
            unknownDisplay(displayId(1), "\u0000")
        }
        assertThrows(IllegalArgumentException::class.java) {
            QuicDisplayTarget(
                displayId(1),
                byteArrayOf(0xc3.toByte()),
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            unknownDisplay(displayId(1), "x".repeat(257))
        }
        assertThrows(IllegalArgumentException::class.java) {
            knownDisplay(1, "Display", width = -1)
        }
        assertThrows(IllegalArgumentException::class.java) {
            knownDisplay(1, "Display", height = 0x1_0000_0000L)
        }
        assertThrows(IllegalArgumentException::class.java) {
            knownDisplay(1, "Display", refreshNumerator = 0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            knownDisplay(1, "Display", refreshDenominator = 0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            knownDisplay(
                1,
                "Display",
                flags = QuicDisplayTarget.FLAG_METADATA_KNOWN or 0x08,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            QuicDisplayTarget(
                displayId(1),
                "Unknown".toByteArray(),
                1920,
                0,
                0,
                0,
                0,
                0,
                0,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            QuicDisplayTarget(
                displayId(1),
                "Unknown".toByteArray(),
                0,
                0,
                0,
                0,
                1,
                0,
                0,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            QuicDisplayTarget(
                displayId(1),
                "Unknown".toByteArray(),
                0,
                0,
                0,
                0,
                0,
                0,
                QuicDisplayTarget.FLAG_PRIMARY,
            )
        }
    }

    /** Verifies snapshot correlation, revision, limit, ordering, and list ownership invariants. */
    @Test
    fun snapshotEnforcesBoundsOrderingAndImmutability() {
        val input =
            mutableListOf(
                unknownDisplay(displayId(1), "First"),
                knownDisplay(2, "Second"),
            )
        val snapshot = DisplayCatalogSnapshot(3, Long.MIN_VALUE, input)
        input.clear()

        assertEquals(2, snapshot.displays.size)
        assertEquals("First", snapshot.displays[0].label)
        assertEquals("Second", snapshot.displays[1].label)
        assertEquals(Long.MIN_VALUE, snapshot.catalogRevision)
        assertThrows(UnsupportedOperationException::class.java) {
            @Suppress("UNCHECKED_CAST")
            (snapshot.displays as MutableList<QuicDisplayTarget>).clear()
        }

        assertThrows(IllegalArgumentException::class.java) {
            DisplayCatalogSnapshot(2, 1, emptyList())
        }
        assertThrows(IllegalArgumentException::class.java) {
            DisplayCatalogSnapshot(3, 0, emptyList())
        }
        assertThrows(IllegalArgumentException::class.java) {
            DisplayCatalogSnapshot(
                3,
                1,
                List(DisplayCatalogSnapshot.MAXIMUM_DISPLAYS + 1) { index ->
                    unknownDisplay(displayId(index + 1), "Display $index")
                },
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            DisplayCatalogSnapshot(
                3,
                1,
                listOf(
                    unknownDisplay(displayId(2), "Second"),
                    unknownDisplay(displayId(1), "First"),
                ),
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            DisplayCatalogSnapshot(
                3,
                1,
                listOf(
                    unknownDisplay(displayId(1), "First"),
                    unknownDisplay(displayId(1), "Duplicate"),
                ),
            )
        }
    }

    private companion object {
        fun displayId(firstByte: Int): ByteArray =
            ByteArray(QuicDisplayTarget.DISPLAY_ID_BYTES).also {
                it[0] = firstByte.toByte()
            }

        fun unknownDisplay(
            id: ByteArray,
            label: String,
        ): QuicDisplayTarget =
            QuicDisplayTarget(
                id,
                label.toByteArray(),
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            )

        fun knownDisplay(
            idFirstByte: Int,
            label: String,
            width: Long = 1920,
            height: Long = 1080,
            refreshNumerator: Long = 60,
            refreshDenominator: Long = 1,
            originX: Int = 0,
            flags: Int = QuicDisplayTarget.FLAG_METADATA_KNOWN,
        ): QuicDisplayTarget =
            QuicDisplayTarget(
                displayId(idFirstByte),
                label.toByteArray(),
                width,
                height,
                refreshNumerator,
                refreshDenominator,
                originX,
                0,
                flags,
            )
    }
}
