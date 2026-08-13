package com.limelight.nvstream.quic.input

import android.view.KeyEvent

private const val KEYBOARD_USAGE_PAGE = 0x0007
private const val HID_LEFT_CONTROL = 0x00e0
private const val HID_RIGHT_GUI = 0x00e7

/**
 * One canonical reliable physical-keyboard edge.
 *
 * @property usagePage USB HID usage page.
 * @property usage Usage within [usagePage].
 * @property pressed Whether this is a press rather than a release.
 * @property modifiers USB HID boot-keyboard modifier state after this edge.
 */
data class DirectDisplayKeyUpdate(
    val usagePage: Int,
    val usage: Int,
    val pressed: Boolean,
    val modifiers: Int,
) {
    init {
        require(usagePage in 1..USHORT_MAX) { "usagePage must be an unsigned nonzero 16-bit value" }
        require(usage in 1..USHORT_MAX) { "usage must be an unsigned nonzero 16-bit value" }
        require(modifiers in 0..UCHAR_MAX) { "modifiers must be an unsigned 8-bit value" }
        if (usagePage == KEYBOARD_USAGE_PAGE && usage in HID_LEFT_CONTROL..HID_RIGHT_GUI) {
            val modifier = 1 shl (usage - HID_LEFT_CONTROL)
            require((modifiers and modifier != 0) == pressed) {
                "modifier snapshot must contain the modifier edge state"
            }
        }
    }

    private companion object {
        const val USHORT_MAX = 0xffff
        const val UCHAR_MAX = 0xff
    }
}

/** Result of mapping one Android key event without emitting duplicate key state. */
internal sealed interface DirectDisplayKeyMappingResult {
    /** The event is not a supported physical-keyboard key. */
    data object Unsupported : DirectDisplayKeyMappingResult

    /** The event is a duplicate press or an unmatched release and needs no wire edge. */
    data object Consumed : DirectDisplayKeyMappingResult

    /** One new reliable edge must be submitted. */
    data class Update(
        val value: DirectDisplayKeyUpdate,
    ) : DirectDisplayKeyMappingResult
}

/**
 * Maps Android physical-keyboard events to USB HID usage-page-seven edges.
 *
 * Linux evdev scan codes are preferred because they preserve physical key location across Android
 * keyboard layouts. Android key codes are a functional fallback for devices that report no scan
 * code. Press ownership is retained per device so release and device-removal cleanup always use the
 * exact usage accepted on key down.
 */
internal class DirectDisplayKeyboardMapper {
    private data class KeyIdentity(
        val deviceId: Int,
        val physicalCode: Int,
    )

    private val pressedKeys = LinkedHashMap<KeyIdentity, Int>()

    /**
     * Map one DOWN or UP event and update local pressed-key ownership.
     *
     * @param event Android key event from an alphabetic physical keyboard.
     * @return Unsupported, consumed duplicate state, or one new canonical edge.
     */
    fun map(event: KeyEvent): DirectDisplayKeyMappingResult {
        if (event.action != KeyEvent.ACTION_DOWN && event.action != KeyEvent.ACTION_UP) {
            return DirectDisplayKeyMappingResult.Unsupported
        }
        val identity =
            KeyIdentity(
                event.deviceId,
                if (event.scanCode > 0) event.scanCode else -event.keyCode - 1,
            )
        if (event.action == KeyEvent.ACTION_UP) {
            val usage = pressedKeys.remove(identity)
            if (usage == null) {
                return if (hidUsage(event) == null) {
                    DirectDisplayKeyMappingResult.Unsupported
                } else {
                    DirectDisplayKeyMappingResult.Consumed
                }
            }
            return if (pressedKeys.containsValue(usage)) {
                DirectDisplayKeyMappingResult.Consumed
            } else {
                DirectDisplayKeyMappingResult.Update(update(usage, pressed = false))
            }
        }

        val usage = hidUsage(event) ?: return DirectDisplayKeyMappingResult.Unsupported
        if (pressedKeys.containsKey(identity)) {
            return DirectDisplayKeyMappingResult.Consumed
        }
        val alreadyPressed = pressedKeys.containsValue(usage)
        pressedKeys[identity] = usage
        return if (alreadyPressed) {
            DirectDisplayKeyMappingResult.Consumed
        } else {
            DirectDisplayKeyMappingResult.Update(update(usage, pressed = true))
        }
    }

    /**
     * Release every key owned by one removed Android input device.
     *
     * @param deviceId Removed Android device identifier.
     * @return Reliable releases in reverse press order with exact post-edge modifier snapshots.
     */
    fun releaseDevice(deviceId: Int): List<DirectDisplayKeyUpdate> =
        releaseMatching { it.deviceId == deviceId }

    /**
     * Release every locally pressed key before focus or stream ownership disappears.
     *
     * @return Reliable releases in reverse press order with exact post-edge modifier snapshots.
     */
    fun releaseAll(): List<DirectDisplayKeyUpdate> = releaseMatching { true }

    /** Discard local ownership after transport failure or complete session retirement. */
    fun clear() {
        pressedKeys.clear()
    }

    private fun releaseMatching(predicate: (KeyIdentity) -> Boolean): List<DirectDisplayKeyUpdate> {
        val identities = pressedKeys.keys.filter(predicate).asReversed()
        if (identities.isEmpty()) {
            return emptyList()
        }
        return ArrayList<DirectDisplayKeyUpdate>(identities.size).apply {
            for (identity in identities) {
                val usage = pressedKeys.remove(identity) ?: continue
                if (!pressedKeys.containsValue(usage)) {
                    add(update(usage, pressed = false))
                }
            }
        }
    }

    private fun update(
        usage: Int,
        pressed: Boolean,
    ): DirectDisplayKeyUpdate =
        DirectDisplayKeyUpdate(
            usagePage = KEYBOARD_USAGE_PAGE,
            usage = usage,
            pressed = pressed,
            modifiers = modifierState(),
        )

    private fun modifierState(): Int =
        pressedKeys.values.fold(0) { state, usage ->
            if (usage in HID_LEFT_CONTROL..HID_RIGHT_GUI) {
                state or (1 shl (usage - HID_LEFT_CONTROL))
            } else {
                state
            }
        }

    private fun hidUsage(event: KeyEvent): Int? =
        if (event.scanCode > 0) {
            evdevToHidUsage(event.scanCode) ?: androidKeyCodeToHidUsage(event.keyCode)
        } else {
            androidKeyCodeToHidUsage(event.keyCode)
        }

    private companion object {

        /** Map Linux input-event keyboard codes to USB HID keyboard usages. */
        fun evdevToHidUsage(scanCode: Int): Int? =
            when (scanCode) {
                in 2..10 -> 0x1e + (scanCode - 2)
                in 59..68 -> 0x3a + (scanCode - 59)
                in 183..194 -> 0x68 + (scanCode - 183)
                1 -> 0x29
                11 -> 0x27
                12 -> 0x2d
                13 -> 0x2e
                14 -> 0x2a
                15 -> 0x2b
                16 -> 0x14
                17 -> 0x1a
                18 -> 0x08
                19 -> 0x15
                20 -> 0x17
                21 -> 0x1c
                22 -> 0x18
                23 -> 0x0c
                24 -> 0x12
                25 -> 0x13
                26 -> 0x2f
                27 -> 0x30
                28 -> 0x28
                29 -> HID_LEFT_CONTROL
                30 -> 0x04
                31 -> 0x16
                32 -> 0x07
                33 -> 0x09
                34 -> 0x0a
                35 -> 0x0b
                36 -> 0x0d
                37 -> 0x0e
                38 -> 0x0f
                39 -> 0x33
                40 -> 0x34
                41 -> 0x35
                42 -> 0x00e1
                43 -> 0x31
                44 -> 0x1d
                45 -> 0x1b
                46 -> 0x06
                47 -> 0x19
                48 -> 0x05
                49 -> 0x11
                50 -> 0x10
                51 -> 0x36
                52 -> 0x37
                53 -> 0x38
                54 -> 0x00e5
                55 -> 0x55
                56 -> 0x00e2
                57 -> 0x2c
                58 -> 0x39
                69 -> 0x53
                70 -> 0x47
                71 -> 0x5f
                72 -> 0x60
                73 -> 0x61
                74 -> 0x56
                75 -> 0x5c
                76 -> 0x5d
                77 -> 0x5e
                78 -> 0x57
                79 -> 0x59
                80 -> 0x5a
                81 -> 0x5b
                82 -> 0x62
                83 -> 0x63
                86 -> 0x64
                87 -> 0x44
                88 -> 0x45
                95, 121 -> 0x85
                96 -> 0x58
                97 -> 0x00e4
                98 -> 0x54
                99 -> 0x46
                100 -> 0x00e6
                102 -> 0x4a
                103 -> 0x52
                104 -> 0x4b
                105 -> 0x50
                106 -> 0x4f
                107 -> 0x4d
                108 -> 0x51
                109 -> 0x4e
                110 -> 0x49
                111 -> 0x4c
                117 -> 0x67
                119 -> 0x48
                125 -> 0x00e3
                126 -> HID_RIGHT_GUI
                127, 139 -> 0x65
                else -> null
            }

        /** Map Android logical key codes when an evdev scan code is unavailable. */
        fun androidKeyCodeToHidUsage(keyCode: Int): Int? =
            when (keyCode) {
                in KeyEvent.KEYCODE_A..KeyEvent.KEYCODE_Z -> 0x04 + (keyCode - KeyEvent.KEYCODE_A)
                in KeyEvent.KEYCODE_1..KeyEvent.KEYCODE_9 -> 0x1e + (keyCode - KeyEvent.KEYCODE_1)
                in KeyEvent.KEYCODE_F1..KeyEvent.KEYCODE_F12 -> 0x3a + (keyCode - KeyEvent.KEYCODE_F1)
                in KeyEvent.KEYCODE_NUMPAD_1..KeyEvent.KEYCODE_NUMPAD_9 ->
                    0x59 + (keyCode - KeyEvent.KEYCODE_NUMPAD_1)
                KeyEvent.KEYCODE_0 -> 0x27
                KeyEvent.KEYCODE_ENTER -> 0x28
                KeyEvent.KEYCODE_ESCAPE -> 0x29
                KeyEvent.KEYCODE_DEL -> 0x2a
                KeyEvent.KEYCODE_TAB -> 0x2b
                KeyEvent.KEYCODE_SPACE -> 0x2c
                KeyEvent.KEYCODE_MINUS -> 0x2d
                KeyEvent.KEYCODE_EQUALS -> 0x2e
                KeyEvent.KEYCODE_LEFT_BRACKET -> 0x2f
                KeyEvent.KEYCODE_RIGHT_BRACKET -> 0x30
                KeyEvent.KEYCODE_BACKSLASH -> 0x31
                KeyEvent.KEYCODE_SEMICOLON -> 0x33
                KeyEvent.KEYCODE_APOSTROPHE -> 0x34
                KeyEvent.KEYCODE_GRAVE -> 0x35
                KeyEvent.KEYCODE_COMMA -> 0x36
                KeyEvent.KEYCODE_PERIOD -> 0x37
                KeyEvent.KEYCODE_SLASH -> 0x38
                KeyEvent.KEYCODE_CAPS_LOCK -> 0x39
                KeyEvent.KEYCODE_SYSRQ -> 0x46
                KeyEvent.KEYCODE_SCROLL_LOCK -> 0x47
                KeyEvent.KEYCODE_BREAK -> 0x48
                KeyEvent.KEYCODE_INSERT -> 0x49
                KeyEvent.KEYCODE_MOVE_HOME -> 0x4a
                KeyEvent.KEYCODE_PAGE_UP -> 0x4b
                KeyEvent.KEYCODE_FORWARD_DEL -> 0x4c
                KeyEvent.KEYCODE_MOVE_END -> 0x4d
                KeyEvent.KEYCODE_PAGE_DOWN -> 0x4e
                KeyEvent.KEYCODE_DPAD_RIGHT -> 0x4f
                KeyEvent.KEYCODE_DPAD_LEFT -> 0x50
                KeyEvent.KEYCODE_DPAD_DOWN -> 0x51
                KeyEvent.KEYCODE_DPAD_UP -> 0x52
                KeyEvent.KEYCODE_NUM_LOCK -> 0x53
                KeyEvent.KEYCODE_NUMPAD_DIVIDE -> 0x54
                KeyEvent.KEYCODE_NUMPAD_MULTIPLY -> 0x55
                KeyEvent.KEYCODE_NUMPAD_SUBTRACT -> 0x56
                KeyEvent.KEYCODE_NUMPAD_ADD -> 0x57
                KeyEvent.KEYCODE_NUMPAD_ENTER -> 0x58
                KeyEvent.KEYCODE_NUMPAD_0 -> 0x62
                KeyEvent.KEYCODE_NUMPAD_DOT -> 0x63
                KeyEvent.KEYCODE_MENU -> 0x65
                KeyEvent.KEYCODE_NUMPAD_EQUALS -> 0x67
                KeyEvent.KEYCODE_NUMPAD_COMMA -> 0x85
                KeyEvent.KEYCODE_CTRL_LEFT -> HID_LEFT_CONTROL
                KeyEvent.KEYCODE_SHIFT_LEFT -> 0x00e1
                KeyEvent.KEYCODE_ALT_LEFT -> 0x00e2
                KeyEvent.KEYCODE_META_LEFT -> 0x00e3
                KeyEvent.KEYCODE_CTRL_RIGHT -> 0x00e4
                KeyEvent.KEYCODE_SHIFT_RIGHT -> 0x00e5
                KeyEvent.KEYCODE_ALT_RIGHT -> 0x00e6
                KeyEvent.KEYCODE_META_RIGHT -> HID_RIGHT_GUI
                else -> null
            }
    }
}
