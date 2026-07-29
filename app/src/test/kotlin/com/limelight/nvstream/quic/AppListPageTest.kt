package com.limelight.nvstream.quic

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Exercises the JNI-facing immutable application catalog values without loading native code.
 */
class AppListPageTest {
    /** Verifies text and optional capability bytes are validated and defensively retained. */
    @Test
    fun applicationDefensivelyRetainsCanonicalFields() {
        val applicationId = "desktop".toByteArray()
        val displayName = "Desktop 🖥".toByteArray()
        val digest = ByteArray(32) { it.toByte() }
        val application = QuicApplication(applicationId, displayName, digest)

        applicationId.fill(0)
        displayName.fill(0)
        digest.fill(0)

        assertEquals("desktop", application.applicationId)
        assertEquals("Desktop 🖥", application.displayName)
        assertTrue(application.hasIconAsset)
        assertArrayEquals(ByteArray(32) { it.toByte() }, application.copyIconAssetSha256())
        application.copyIconAssetSha256()?.fill(7)
        assertArrayEquals(ByteArray(32) { it.toByte() }, application.copyIconAssetSha256())
    }

    /** Verifies invalid UTF-8, embedded NUL, empty text, and digest length fail locally. */
    @Test
    fun applicationRejectsInvalidFields() {
        assertThrows(IllegalArgumentException::class.java) {
            QuicApplication(ByteArray(0), "Desktop".toByteArray(), null)
        }
        assertThrows(IllegalArgumentException::class.java) {
            QuicApplication(byteArrayOf(0), "Desktop".toByteArray(), null)
        }
        assertThrows(IllegalArgumentException::class.java) {
            QuicApplication(byteArrayOf(0xc3.toByte()), "Desktop".toByteArray(), null)
        }
        assertThrows(IllegalArgumentException::class.java) {
            QuicApplication("desktop".toByteArray(), ByteArray(257) { 1 }, null)
        }
        assertThrows(IllegalArgumentException::class.java) {
            QuicApplication("desktop".toByteArray(), "Desktop".toByteArray(), ByteArray(31))
        }
    }

    /** Verifies page ordering, count, correlation, and opaque-cursor ownership. */
    @Test
    fun pageEnforcesOrderingAndDefensivelyRetainsCursor() {
        val cursor = ByteArray(16) { (it + 1).toByte() }
        val page =
            AppListPage(
                3,
                listOf(
                    application("desktop", "Desktop"),
                    application("steam", "Steam"),
                ),
                cursor,
            )
        cursor.fill(0)

        assertEquals(2, page.applications.size)
        assertTrue(page.hasNextPage)
        assertArrayEquals(ByteArray(16) { (it + 1).toByte() }, page.copyNextCursor())
        page.copyNextCursor()?.fill(7)
        assertArrayEquals(ByteArray(16) { (it + 1).toByte() }, page.copyNextCursor())

        assertThrows(IllegalArgumentException::class.java) {
            AppListPage(2, emptyList(), null)
        }
        assertThrows(IllegalArgumentException::class.java) {
            AppListPage(3, emptyList(), ByteArray(15))
        }
        assertThrows(IllegalArgumentException::class.java) {
            AppListPage(3, emptyList(), ByteArray(16))
        }
        assertThrows(IllegalArgumentException::class.java) {
            AppListPage(
                3,
                listOf(
                    application("steam", "Steam"),
                    application("desktop", "Desktop"),
                ),
                null,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            AppListPage(
                3,
                List(129) {
                    application("%03d".format(it), "Application $it")
                },
                null,
            )
        }
    }

    /** Verifies application value semantics include the optional icon digest. */
    @Test
    fun applicationValueSemanticsIncludeDigest() {
        val first = QuicApplication("id".toByteArray(), "Name".toByteArray(), ByteArray(32))
        val same = QuicApplication("id".toByteArray(), "Name".toByteArray(), ByteArray(32))
        val different =
            QuicApplication(
                "id".toByteArray(),
                "Name".toByteArray(),
                ByteArray(32).also { it[0] = 1 },
            )

        assertEquals(first, same)
        assertEquals(first.hashCode(), same.hashCode())
        assertNotEquals(first, different)
        assertFalse(QuicApplication("id".toByteArray(), "Name".toByteArray(), null).hasIconAsset)
    }

    private fun application(
        id: String,
        name: String,
    ): QuicApplication = QuicApplication(id.toByteArray(), name.toByteArray(), null)
}
