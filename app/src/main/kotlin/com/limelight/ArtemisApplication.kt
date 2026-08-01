package com.limelight

import android.app.Application
import android.widget.Toast
import com.limelight.nvstream.quic.QuicSecurityRuntime
import com.limelight.profiles.ProfilesManager

/**
 * Process owner for Artemis application services.
 *
 * The single Artemis product creates one application-scoped QUIC security runtime. Activities
 * may borrow that runtime but must never construct Host stores, Keystore managers, proof queues,
 * or Pairing actors themselves.
 */
class ArtemisApplication : Application() {
    @Volatile
    private var retainedQuicSecurityRuntime: QuicSecurityRuntime? = null

    /**
     * The sole process-level protocol-v1 security runtime.
     *
     * The lazy path exists for deterministic Application tests; a real process eagerly creates
     * this owner from [onCreate].
     *
     * @throws IllegalStateException when runtime construction fails.
     */
    val quicSecurityRuntime: QuicSecurityRuntime
        get() {
            retainedQuicSecurityRuntime?.let { return it }
            return synchronized(this) {
                retainedQuicSecurityRuntime
                    ?: QuicSecurityRuntime.create(this).also {
                        retainedQuicSecurityRuntime = it
                    }
            }
        }

    /**
     * Initialize process services after Android attaches the Application context.
     */
    override fun onCreate() {
        super.onCreate()
        quicSecurityRuntime
        val profilesManager = ProfilesManager.getInstance()
        if (!profilesManager.load(this)) {
            Toast.makeText(
                this,
                R.string.profile_manager_failed_to_load,
                Toast.LENGTH_LONG,
            ).show()
        }
    }
}
