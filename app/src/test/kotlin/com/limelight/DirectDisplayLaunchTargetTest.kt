package com.limelight

import com.limelight.nvstream.quic.QuicDisplayTarget
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * Exercises the minimal exact-screen Activity handoff value.
 */
class DirectDisplayLaunchTargetTest {
    /**
     * Verifies defensive copies and sanitized diagnostic text.
     */
    @Test
    fun targetRetainsOnlyCanonicalExactIdentity() {
        val displayId =
            ByteArray(QuicDisplayTarget.DISPLAY_ID_BYTES).also {
                it[0] = 7
            }
        val target = DirectDisplayLaunchTarget(HOST_ID_TEXT, displayId, Long.MIN_VALUE)
        displayId.fill(0)

        assertArrayEquals(
            ByteArray(QuicDisplayTarget.DISPLAY_ID_BYTES).also { it[0] = 7 },
            target.copyDisplayId(),
        )
        assertArrayEquals(
            ByteArray(16) { (it + 1).toByte() },
            target.copyHostId(),
        )
        assertFalse(target.toString().contains("[7,"))
    }

    /**
     * Verifies malformed, noncanonical, zero, and missing-revision identities are rejected.
     */
    @Test
    fun targetRejectsNoncanonicalOrIncompleteIdentity() {
        val displayId =
            ByteArray(QuicDisplayTarget.DISPLAY_ID_BYTES).also {
                it[0] = 1
            }
        assertThrows(IllegalArgumentException::class.java) {
            DirectDisplayLaunchTarget(HOST_ID_TEXT.uppercase(), displayId, 1)
        }
        assertThrows(IllegalArgumentException::class.java) {
            DirectDisplayLaunchTarget("not-a-host", displayId, 1)
        }
        assertThrows(IllegalArgumentException::class.java) {
            DirectDisplayLaunchTarget(HOST_ID_TEXT, ByteArray(16), 1)
        }
        assertThrows(IllegalArgumentException::class.java) {
            DirectDisplayLaunchTarget(HOST_ID_TEXT, displayId, 0)
        }
    }

    private companion object {
        const val HOST_ID_TEXT = "01020304-0506-0708-090a-0b0c0d0e0f10"
    }
}
