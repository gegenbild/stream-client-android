package com.limelight.nvstream.quic.input

import android.view.InputDevice
import android.view.KeyEvent
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** Verifies physical Android keys become exact USB HID keyboard edges. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class DirectDisplayKeyboardMapperTest {
    /** Verifies physical scan codes preserve key location and post-edge modifier state. */
    @Test
    fun scanCodesMapToHidWithExactModifierSnapshots() {
        val mapper = DirectDisplayKeyboardMapper()

        assertEquals(
            DirectDisplayKeyUpdate(0x0007, 0x00e0, true, 0x01),
            update(mapper.map(keyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_CTRL_LEFT, 29))),
        )
        assertEquals(
            DirectDisplayKeyUpdate(0x0007, 0x0006, true, 0x01),
            update(mapper.map(keyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_C, 46))),
        )
        assertEquals(
            DirectDisplayKeyUpdate(0x0007, 0x0006, false, 0x01),
            update(mapper.map(keyEvent(KeyEvent.ACTION_UP, KeyEvent.KEYCODE_C, 46))),
        )
        assertEquals(
            DirectDisplayKeyUpdate(0x0007, 0x00e0, false, 0x00),
            update(mapper.map(keyEvent(KeyEvent.ACTION_UP, KeyEvent.KEYCODE_CTRL_LEFT, 29))),
        )
    }

    /** Verifies Android repeats and duplicate physical usages never create duplicate Host state. */
    @Test
    fun duplicateUsageOwnershipReleasesOnlyAfterLastDevice() {
        val mapper = DirectDisplayKeyboardMapper()
        val firstDown = keyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_A, 30, deviceId = 3)
        val repeatDown = keyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_A, 30, deviceId = 3, repeatCount = 1)
        val secondDown = keyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_A, 30, deviceId = 7)

        assertEquals(
            DirectDisplayKeyUpdate(0x0007, 0x0004, true, 0),
            update(mapper.map(firstDown)),
        )
        assertEquals(DirectDisplayKeyMappingResult.Consumed, mapper.map(repeatDown))
        assertEquals(DirectDisplayKeyMappingResult.Consumed, mapper.map(secondDown))
        assertEquals(emptyList<DirectDisplayKeyUpdate>(), mapper.releaseDevice(3))
        assertEquals(
            listOf(DirectDisplayKeyUpdate(0x0007, 0x0004, false, 0)),
            mapper.releaseDevice(7),
        )
    }

    /** Verifies focus loss releases keys in reverse order with each resulting modifier snapshot. */
    @Test
    fun releaseAllUnwindsKeysAndModifiersInReverseOrder() {
        val mapper = DirectDisplayKeyboardMapper()
        update(mapper.map(keyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_CTRL_LEFT, 29)))
        update(mapper.map(keyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_ALT_LEFT, 56)))
        update(mapper.map(keyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_A, 30)))

        assertEquals(
            listOf(
                DirectDisplayKeyUpdate(0x0007, 0x0004, false, 0x05),
                DirectDisplayKeyUpdate(0x0007, 0x00e2, false, 0x01),
                DirectDisplayKeyUpdate(0x0007, 0x00e0, false, 0x00),
            ),
            mapper.releaseAll(),
        )
        assertEquals(emptyList<DirectDisplayKeyUpdate>(), mapper.releaseAll())
    }

    /** Verifies logical Android key codes are used only when no physical scan code is available. */
    @Test
    fun keyCodeFallbackMapsSupportedKeysAndRejectsMediaKeys() {
        val mapper = DirectDisplayKeyboardMapper()

        assertEquals(
            DirectDisplayKeyUpdate(0x0007, 0x003e, true, 0),
            update(mapper.map(keyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_F5, 0))),
        )
        assertEquals(
            DirectDisplayKeyMappingResult.Unsupported,
            mapper.map(keyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_VOLUME_UP, 115)),
        )
    }

    /** Verifies Android's reserved Super keys retain their physical side and modifier state. */
    @Test
    fun superKeysMapToGuiModifierEdges() {
        val mapper = DirectDisplayKeyboardMapper()

        assertEquals(
            DirectDisplayKeyUpdate(0x0007, 0x00e3, true, 0x08),
            update(mapper.map(keyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_META_LEFT, 125))),
        )
        assertEquals(
            DirectDisplayKeyUpdate(0x0007, 0x00e3, false, 0),
            update(mapper.map(keyEvent(KeyEvent.ACTION_UP, KeyEvent.KEYCODE_META_LEFT, 125))),
        )
        assertEquals(
            DirectDisplayKeyUpdate(0x0007, 0x00e7, true, 0x80),
            update(mapper.map(keyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_META_RIGHT, 126))),
        )
    }

    /** Verifies modifier edges cannot carry a contradictory boot-keyboard snapshot. */
    @Test
    fun keyUpdateRejectsContradictoryModifierState() {
        assertThrows(IllegalArgumentException::class.java) {
            DirectDisplayKeyUpdate(0x0007, 0x00e1, true, 0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            DirectDisplayKeyUpdate(0x0007, 0x00e1, false, 0x02)
        }
    }

    private fun update(result: DirectDisplayKeyMappingResult): DirectDisplayKeyUpdate =
        (result as DirectDisplayKeyMappingResult.Update).value

    private fun keyEvent(
        action: Int,
        keyCode: Int,
        scanCode: Int,
        deviceId: Int = 3,
        repeatCount: Int = 0,
    ): KeyEvent =
        KeyEvent(
            1L,
            2L,
            action,
            keyCode,
            repeatCount,
            0,
            deviceId,
            scanCode,
            0,
            InputDevice.SOURCE_KEYBOARD,
        )
}
