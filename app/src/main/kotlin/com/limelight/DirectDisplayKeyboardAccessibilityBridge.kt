package com.limelight

import android.view.KeyEvent

/**
 * Process-local handoff from Android's optional accessibility key filter to the foreground stream.
 *
 * The current Activity is the sole key owner. Replacing the receiver is intentional during an
 * Activity transition, while identity-checked detach prevents the retiring Activity from clearing
 * its replacement. Returning false leaves the event to Android's normal dispatch path.
 */
object DirectDisplayKeyboardAccessibilityBridge {
    /** Receiver implemented only by the foreground Direct Display Activity. */
    interface Receiver {
        /** Return true only when the stream path consumed the key event. */
        fun onAccessibilityKeyEvent(event: KeyEvent): Boolean
    }

    @Volatile
    private var receiver: Receiver? = null

    internal fun attach(value: Receiver) {
        receiver = value
    }

    internal fun detach(value: Receiver) {
        if (receiver === value) {
            receiver = null
        }
    }

    /** Route one filtered key synchronously; accessibility dispatch cannot be deferred. */
    @JvmStatic
    fun dispatch(event: KeyEvent): Boolean = receiver?.onAccessibilityKeyEvent(event) == true
}
