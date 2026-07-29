package com.limelight;

import android.app.Application;
import android.widget.Toast;

import com.limelight.nvstream.quic.QuicSecurityRuntime;
import com.limelight.profiles.ProfilesManager;

/**
 * Process owner for Artemis application services.
 *
 * <p>The QUIC product flavor creates one application-scoped security runtime. Activities may
 * borrow that runtime but must never construct Host stores, Keystore managers, proof queues, or
 * Pairing actors themselves.
 */
public class ArtemisApplication extends Application {
    private volatile QuicSecurityRuntime quicSecurityRuntime;

    /**
     * Initialize process services after Android attaches the Application context.
     */
    @Override
    public void onCreate() {
        super.onCreate();
        if (BuildConfig.QUIC_TRANSPORT && getBaseContext() != null) {
            getQuicSecurityRuntime();
        }
        ProfilesManager profilesManager = ProfilesManager.getInstance();
        if (!profilesManager.load(this)) {
            Toast.makeText(this, R.string.profile_manager_failed_to_load, Toast.LENGTH_LONG).show();
        }
    }

    /**
     * Get the sole process-level protocol-v1 security runtime.
     *
     * <p>The lazy path exists for deterministic Application tests; a real QUIC process eagerly
     * creates this owner from {@link #onCreate()}.
     *
     * @return Application-owned runtime.
     * @throws IllegalStateException If this build flavor does not contain the QUIC transport.
     */
    public QuicSecurityRuntime getQuicSecurityRuntime() {
        if (!BuildConfig.QUIC_TRANSPORT) {
            throw new IllegalStateException("QUIC security is unavailable in this build flavor");
        }
        QuicSecurityRuntime current = quicSecurityRuntime;
        if (current != null) {
            return current;
        }
        synchronized (this) {
            current = quicSecurityRuntime;
            if (current == null) {
                current = QuicSecurityRuntime.create(this);
                quicSecurityRuntime = current;
            }
            return current;
        }
    }
}
