package com.limelight.preferences

import android.app.Application
import androidx.preference.CheckBoxPreference
import androidx.preference.ListPreference
import androidx.preference.PreferenceManager
import androidx.preference.SeekBarPreference
import androidx.test.core.app.ApplicationProvider
import com.limelight.R
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.xmlpull.v1.XmlPullParser

/** Verifies that streaming settings remain inside the single screen-streaming product boundary. */
@RunWith(RobolectricTestRunner::class)
@Config(
    sdk = [31, 33],
    application = Application::class,
)
class StreamSettingsProductBoundaryTest {
    private val application: Application
        get() = ApplicationProvider.getApplicationContext()

    /** The settings resource contains the Direct Display inputs and two categories. */
    @Test
    fun preferencesExposeOnlyDirectDisplayInputs() {
        assertEquals(
            setOf(
                "category_video_settings",
                "list_resolution",
                "list_fps",
                "seekbar_bitrate_kbps",
                "checkbox_direct_display_immediate_video",
                "checkbox_legacy_streaming_minor",
                "video_format",
                "checkbox_enable_hdr",
                "category_audio_settings",
                "checkbox_enable_audiofx",
                "checkbox_enable_microphone",
                "list_mic_bitrate",
            ),
            preferenceKeys(),
        )
    }

    /** A framework recreation constructs a fresh no-argument settings Fragment. */
    @Test
    fun activityRecreationRestoresFreshSettingsFragment() {
        val controller = Robolectric.buildActivity(StreamSettings::class.java).setup()
        try {
            val firstActivity = controller.get()
            firstActivity.supportFragmentManager.executePendingTransactions()
            val firstFragment =
                firstActivity.supportFragmentManager.findFragmentById(R.id.stream_settings)
            assertNotNull(firstFragment)
            assertTrue(firstFragment is StreamSettings.SettingsFragment)

            controller.recreate()

            val replacementActivity = controller.get()
            replacementActivity.supportFragmentManager.executePendingTransactions()
            val replacementFragment =
                replacementActivity.supportFragmentManager.findFragmentById(R.id.stream_settings)
            assertNotSame(firstActivity, replacementActivity)
            assertNotNull(replacementFragment)
            assertTrue(replacementFragment is StreamSettings.SettingsFragment)
            assertNotSame(firstFragment, replacementFragment)
        } finally {
            controller.pause().stop().destroy()
        }
    }

    @Test
    fun immediateVideoSelectionIsReadByTheNextStream() {
        val preferences = PreferenceManager.getDefaultSharedPreferences(application)
        preferences.edit().remove(DirectDisplayPreferenceStore.IMMEDIATE_VIDEO_KEY).commit()
        val controller = Robolectric.buildActivity(StreamSettings::class.java).setup()
        try {
            val activity = controller.get()
            activity.supportFragmentManager.executePendingTransactions()
            val fragment = activity.supportFragmentManager.findFragmentById(R.id.stream_settings)
                as StreamSettings.SettingsFragment
            val option = requireNotNull(fragment.findPreference<CheckBoxPreference>(
                DirectDisplayPreferenceStore.IMMEDIATE_VIDEO_KEY,
            ))
            val store = DirectDisplayPreferenceStore.from(application)
            assertEquals(false, option.isChecked)
            assertEquals(false, store.read().immediateVideoPresentation)
            option.isChecked = true
            assertEquals(true, store.read().immediateVideoPresentation)
            option.isChecked = false
            assertEquals(false, store.read().immediateVideoPresentation)
        } finally {
            controller.pause().stop().destroy()
        }
    }

    /** A media-shape change updates both durable bitrate state and the visible seek bar. */
    @Test
    fun mediaShapeChangeSynchronizesRecommendedBitrateControl() {
        val preferences = PreferenceManager.getDefaultSharedPreferences(application)
        preferences
            .edit()
            .clear()
            .putString(DirectDisplayPreferenceStore.RESOLUTION_KEY, "1280x720")
            .putString(DirectDisplayPreferenceStore.FPS_KEY, "60")
            .putInt(DirectDisplayPreferenceStore.BITRATE_KBPS_KEY, 10_000)
            .commit()
        val controller = Robolectric.buildActivity(StreamSettings::class.java).setup()
        try {
            val activity = controller.get()
            activity.supportFragmentManager.executePendingTransactions()
            val fragment =
                activity.supportFragmentManager.findFragmentById(R.id.stream_settings)
                    as StreamSettings.SettingsFragment
            val resolution =
                requireNotNull(
                    fragment.findPreference<ListPreference>(
                        DirectDisplayPreferenceStore.RESOLUTION_KEY,
                    ),
                )
            val bitrate =
                requireNotNull(
                    fragment.findPreference<SeekBarPreference>(
                        DirectDisplayPreferenceStore.BITRATE_KBPS_KEY,
                    ),
                )

            assertEquals(10_000, bitrate.value)
            assertTrue(resolution.callChangeListener("3840x2160"))

            val recommended =
                DirectDisplayBitratePolicy.recommendedBitrateKbps(
                    width = 3840,
                    height = 2160,
                    frameRateNumerator = 60,
                    frameRateDenominator = 1,
                )
            assertEquals(recommended, bitrate.value)
            assertEquals(
                recommended,
                preferences.getInt(DirectDisplayPreferenceStore.BITRATE_KBPS_KEY, 0),
            )
        } finally {
            controller.pause().stop().destroy()
        }
    }

    /**
     * Read every Android preference key from the streaming settings XML.
     *
     * @return Set of literal preference keys in the resource.
     */
    private fun preferenceKeys(): Set<String> {
        val parser = application.resources.getXml(R.xml.preferences)
        return parser.use {
            buildSet {
                var event = parser.eventType
                while (event != XmlPullParser.END_DOCUMENT) {
                    if (event == XmlPullParser.START_TAG) {
                        parser
                            .getAttributeValue(ANDROID_NAMESPACE, "key")
                            ?.let(::add)
                    }
                    event = parser.next()
                }
            }
        }
    }

    private companion object {
        const val ANDROID_NAMESPACE = "http://schemas.android.com/apk/res/android"
    }
}
