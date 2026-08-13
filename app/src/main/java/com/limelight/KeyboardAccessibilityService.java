package com.limelight;

import android.accessibilityservice.AccessibilityService;
import android.view.KeyEvent;
import android.view.accessibility.AccessibilityEvent;

/**
 * Optional Android key filter for system-reserved physical keyboard shortcuts.
 *
 * <p>The service never owns stream or key state. It synchronously offers each event to the
 * foreground Direct Display Activity and returns false when no stream receiver consumes it.
 */
public final class KeyboardAccessibilityService extends AccessibilityService {
    @Override
    public boolean onKeyEvent(KeyEvent event) {
        return DirectDisplayKeyboardAccessibilityBridge.dispatch(event);
    }

    @Override
    public void onAccessibilityEvent(AccessibilityEvent event) {
        // This service requests no window content and does not consume accessibility events.
    }

    @Override
    public void onInterrupt() {
        // No asynchronous accessibility feedback is produced.
    }
}