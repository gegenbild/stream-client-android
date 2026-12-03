package com.limelight

import android.content.Context
import android.util.Base64
import com.limelight.nvstream.quic.QuicDisplayTarget

/** This device's last presented display for each authenticated host. */
internal class LastStreamedDisplay(context: Context) {
    private val preferences = context.getSharedPreferences("last_streamed_display", Context.MODE_PRIVATE)

    fun remember(target: DirectDisplayLaunchTarget) {
        val value = Base64.encodeToString(target.copyDisplayId(), Base64.NO_WRAP)
        preferences.edit().putString(target.hostId, value).apply()
    }

    fun displayId(hostId: String): ByteArray? {
        val value = preferences.getString(hostId, null) ?: return null
        return try {
            Base64.decode(value, Base64.NO_WRAP).takeIf { it.size == QuicDisplayTarget.DISPLAY_ID_BYTES }
        } catch (_: IllegalArgumentException) {
            null
        }
    }
}
