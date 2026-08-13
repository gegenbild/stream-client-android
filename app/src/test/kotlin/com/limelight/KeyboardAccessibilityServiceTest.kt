package com.limelight

import android.view.InputDevice
import android.view.KeyEvent
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** Verifies the optional accessibility filter has exactly one process-local stream owner. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class KeyboardAccessibilityServiceTest {
    /** A retiring Activity cannot clear its replacement, and no receiver leaves Android in charge. */
    @Test
    fun superKeyIsConsumedOnlyByCurrentReceiver() {
        val first = RecordingReceiver(consume = true)
        val replacement = RecordingReceiver(consume = false)
        val serviceController =
            Robolectric.buildService(KeyboardAccessibilityService::class.java).create()
        val service = serviceController.get()
        val superDown = keyEvent(KeyEvent.ACTION_DOWN)
        try {
            DirectDisplayKeyboardAccessibilityBridge.attach(first)
            assertTrue(service.onKeyEvent(superDown))
            assertSame(superDown, first.events.single())

            DirectDisplayKeyboardAccessibilityBridge.attach(replacement)
            assertFalse(service.onKeyEvent(superDown))
            assertEquals(1, first.events.size)
            assertSame(superDown, replacement.events.single())

            DirectDisplayKeyboardAccessibilityBridge.detach(first)
            replacement.consume = true
            assertTrue(service.onKeyEvent(superDown))

            DirectDisplayKeyboardAccessibilityBridge.detach(replacement)
            assertFalse(service.onKeyEvent(superDown))
        } finally {
            DirectDisplayKeyboardAccessibilityBridge.detach(first)
            DirectDisplayKeyboardAccessibilityBridge.detach(replacement)
            serviceController.destroy()
        }
    }

    private class RecordingReceiver(
        var consume: Boolean,
    ) : DirectDisplayKeyboardAccessibilityBridge.Receiver {
        val events = mutableListOf<KeyEvent>()

        override fun onAccessibilityKeyEvent(event: KeyEvent): Boolean {
            events += event
            return consume
        }
    }

    private fun keyEvent(action: Int): KeyEvent =
        KeyEvent(
            1L,
            2L,
            action,
            KeyEvent.KEYCODE_META_LEFT,
            0,
            KeyEvent.META_META_LEFT_ON,
            3,
            125,
            0,
            InputDevice.SOURCE_KEYBOARD,
        )
}
