package com.limelight.preferences

import android.os.Build
import android.os.Bundle
import android.view.View
import androidx.appcompat.app.AppCompatActivity
import androidx.preference.ListPreference
import androidx.preference.Preference
import androidx.preference.PreferenceFragmentCompat
import androidx.preference.SeekBarPreference as AndroidXSeekBarPreference
import com.limelight.R
import com.limelight.databinding.ActivityStreamSettingsBinding

/**
 * Hosts the four settings consumed by a Direct Display stream.
 *
 * <p>The product no longer exposes Moonlight's application, gamepad, mouse, overlay, profile, or
 * virtual-display preferences. This Activity owns only its current view tree; its Fragment writes
 * the same base preference store read by the direct-stream launch boundary.
 */
class StreamSettings : AppCompatActivity() {
    private var binding: ActivityStreamSettingsBinding? = null

    /**
     * Inflate the settings container and install a framework-recreatable Fragment.
     *
     * @param savedInstanceState Framework state bundle, or `null` for a new instance.
     */
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val activityBinding = ActivityStreamSettingsBinding.inflate(layoutInflater)
        binding = activityBinding
        setContentView(activityBinding.root)
        if (savedInstanceState == null) {
            supportFragmentManager
                .beginTransaction()
                .replace(activityBinding.streamSettings.id, SettingsFragment())
                .commit()
        }
    }

    /** Release the current Activity view tree. */
    override fun onDestroy() {
        binding = null
        super.onDestroy()
    }

    /**
     * Presents a strict Direct Display preference allowlist.
     *
     * <p>Changing the requested resolution or frame rate resets the bitrate to the corresponding
     * recommendation. Moving the bitrate slider afterwards remains an explicit manual override.
     */
    class SettingsFragment : PreferenceFragmentCompat() {
        /**
         * Inflate the bounded preference resource and attach bitrate policy listeners.
         *
         * @param savedInstanceState Framework state bundle.
         * @param rootKey Optional nested preference root key.
         */
        override fun onCreatePreferences(
            savedInstanceState: Bundle?,
            rootKey: String?,
        ) {
            setPreferencesFromResource(R.xml.preferences, rootKey)
            val store = DirectDisplayPreferenceStore.from(requireContext())
            val bitratePreference =
                requirePreference<AndroidXSeekBarPreference>(
                    DirectDisplayPreferenceStore.BITRATE_KBPS_KEY,
                )
            requirePreference<ListPreference>(DirectDisplayPreferenceStore.RESOLUTION_KEY)
                .onPreferenceChangeListener =
                Preference.OnPreferenceChangeListener { _, value ->
                    if (value !is String) {
                        return@OnPreferenceChangeListener false
                    }
                    bitratePreference.value =
                        store.updateRecommendedBitrate(resolution = value)
                    true
                }
            requirePreference<ListPreference>(DirectDisplayPreferenceStore.FPS_KEY)
                .onPreferenceChangeListener =
                Preference.OnPreferenceChangeListener { _, value ->
                    if (value !is String) {
                        return@OnPreferenceChangeListener false
                    }
                    bitratePreference.value =
                        store.updateRecommendedBitrate(fps = value)
                    true
                }
        }

        /**
         * Apply status-bar insets to the recreated preference hierarchy.
         *
         * @param view Fragment root.
         * @param savedInstanceState Framework state bundle.
         */
        override fun onViewCreated(
            view: View,
            savedInstanceState: Bundle?,
        ) {
            super.onViewCreated(view, savedInstanceState)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                view.setOnApplyWindowInsetsListener { v, insets ->
                    v.setPadding(v.paddingLeft, v.paddingTop, v.paddingRight, insets.tappableElementInsets.bottom)
                    insets
                }
                view.requestApplyInsets()
            }
        }

        /**
         * Resolve one required preference from the static product allowlist.
         *
         * @param key Stable SharedPreferences key.
         * @return Typed preference declared by the product XML.
         */
        private inline fun <reified T : Preference> requirePreference(key: String): T =
            requireNotNull(findPreference<T>(key)) {
                "Missing Direct Display preference: $key"
            }
    }
}
