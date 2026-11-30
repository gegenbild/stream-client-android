package com.limelight.preferences

import android.app.Application
import android.content.SharedPreferences
import androidx.preference.PreferenceManager
import androidx.test.core.app.ApplicationProvider
import com.limelight.R
import com.limelight.profiles.ProfilesManager
import com.limelight.profiles.SettingsProfile
import java.util.UUID
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** Exercises the strict base-preference boundary used by Direct Display streams. */
@RunWith(RobolectricTestRunner::class)
@Config(
    sdk = [33],
    application = Application::class,
)
class DirectDisplayPreferenceStoreTest {
    private lateinit var application: Application
    private lateinit var preferences: SharedPreferences
    private lateinit var store: DirectDisplayPreferenceStore

    /** Reset the exact base preference file before each test. */
    @Before
    fun setUp() {
        application = ApplicationProvider.getApplicationContext()
        preferences = PreferenceManager.getDefaultSharedPreferences(application)
        assertTrue(preferences.edit().clear().commit())
        ProfilesManager.getInstance().setActive(null)
        store = DirectDisplayPreferenceStore.from(application)
    }

    /** Leave no active legacy profile for tests outside this class. */
    @After
    fun tearDown() {
        ProfilesManager.getInstance().setActive(null)
        preferences.edit().clear().commit()
    }

    @Test
    fun onlyTheHevcSelectionEnablesTheAdditionalCodecOffer() {
        assertFalse(store.read().preferHevc)
        for (mode in listOf("auto", "neverh265", "forceav1", "forceh265")) {
            preferences.edit().putString(DirectDisplayPreferenceStore.VIDEO_FORMAT_KEY, mode).commit()
            assertEquals(mode == "forceh265", store.read().preferHevc)
        }
    }

    /** Missing values produce one complete safe product snapshot. */
    @Test
    fun missingValuesUseDirectDisplayDefaults() {
        val settings = store.read()

        assertEquals(1280, settings.width)
        assertEquals(720, settings.height)
        assertEquals(60L, settings.frameRateNumerator)
        assertEquals(1L, settings.frameRateDenominator)
        assertEquals(10_000, settings.bitrateKbps)
        assertFalse(settings.enableAudioFx)
        assertFalse(settings.enableMicrophone)
        assertEquals(64, settings.microphoneBitrateKbps)
    }

    /** Valid allowlisted values are retained exactly, including raw kbps. */
    @Test
    fun validValuesAreMappedWithoutUnitConversion() {
        preferences
            .edit()
            .putString(DirectDisplayPreferenceStore.RESOLUTION_KEY, "2560x1440")
            .putString(DirectDisplayPreferenceStore.FPS_KEY, "90")
            .putInt(DirectDisplayPreferenceStore.BITRATE_KBPS_KEY, 19_999)
            .putBoolean(DirectDisplayPreferenceStore.AUDIO_FX_KEY, true)
            .putBoolean(DirectDisplayPreferenceStore.MIC_ENABLED_KEY, true)
            .putString(DirectDisplayPreferenceStore.MIC_BITRATE_KEY, "96")
            .commit()

        val settings = store.read()

        assertEquals(2560, settings.width)
        assertEquals(1440, settings.height)
        assertEquals(90L, settings.frameRateNumerator)
        assertEquals(1L, settings.frameRateDenominator)
        assertEquals(19_999, settings.bitrateKbps)
        assertTrue(settings.enableAudioFx)
        assertTrue(settings.enableMicrophone)
        assertEquals(96, settings.microphoneBitrateKbps)
    }

    /** Every value in the exact product arrays is accepted without an implicit alternative. */
    @Test
    fun everyAllowlistedResolutionAndFrameRateIsAccepted() {
        val resolutions =
            mapOf(
                "640x360" to Pair(640, 360),
                "854x480" to Pair(854, 480),
                "1280x720" to Pair(1280, 720),
                "1920x1080" to Pair(1920, 1080),
                "2560x1440" to Pair(2560, 1440),
                "3840x2160" to Pair(3840, 2160),
            )
        for ((value, dimensions) in resolutions) {
            preferences
                .edit()
                .putString(DirectDisplayPreferenceStore.RESOLUTION_KEY, value)
                .commit()
            val settings = store.read()
            assertEquals("width for $value", dimensions.first, settings.width)
            assertEquals("height for $value", dimensions.second, settings.height)
        }

        for (framesPerSecond in listOf(30L, 60L, 90L, 120L)) {
            preferences
                .edit()
                .putString(DirectDisplayPreferenceStore.FPS_KEY, framesPerSecond.toString())
                .commit()
            val settings = store.read()
            assertEquals(framesPerSecond, settings.frameRateNumerator)
            assertEquals(1L, settings.frameRateDenominator)
        }
    }

    /** Android resources and the strict decoder store expose one identical selection allowlist. */
    @Test
    fun resourceArraysMatchTheTypedStoreAllowlist() {
        assertEquals(
            listOf(
                "640x360",
                "854x480",
                "1280x720",
                "1920x1080",
                "2560x1440",
                "3840x2160",
            ),
            application.resources.getStringArray(R.array.resolution_values).toList(),
        )
        assertEquals(
            listOf("30", "60", "90", "120"),
            application.resources.getStringArray(R.array.fps_values).toList(),
        )
        assertEquals(
            listOf("32", "64", "96", "128"),
            application.resources.getStringArray(R.array.mic_bitrate_values).toList(),
        )
    }

    /** The typed snapshot cannot be constructed outside the same exact UI allowlist. */
    @Test
    fun typedSettingsEnforceProductAllowlist() {
        assertThrows(IllegalArgumentException::class.java) {
            DirectDisplaySettings(3440, 1440, 60, 1, 20_000, false, false, 64)
        }
        assertThrows(IllegalArgumentException::class.java) {
            DirectDisplaySettings(1920, 1080, 2_997, 50, 20_000, false, false, 64)
        }
        assertThrows(IllegalArgumentException::class.java) {
            DirectDisplaySettings(1920, 1080, 60, 1, 20_000, false, true, 48)
        }
    }

    /** Microphone bitrate accepts only canonical strings from the product selection list. */
    @Test
    fun microphoneBitrateRequiresExactStringAllowlist() {
        for ((value, expected) in
            listOf(
                "32" to 32,
                "64" to 64,
                "96" to 96,
                "128" to 128,
                "" to 64,
                "64 " to 64,
                "48" to 64,
                "129" to 64,
            )
        ) {
            preferences
                .edit()
                .putString(DirectDisplayPreferenceStore.MIC_BITRATE_KEY, value)
                .commit()
            assertEquals("microphone bitrate for $value", expected, store.read().microphoneBitrateKbps)
        }

        preferences
            .edit()
            .putInt(DirectDisplayPreferenceStore.MIC_BITRATE_KEY, 96)
            .commit()
        assertEquals(64, store.read().microphoneBitrateKbps)
    }

    /** A malformed resolution falls back without discarding valid FPS, bitrate, or Audio FX. */
    @Test
    fun malformedResolutionFallsBackIndependently() {
        preferences
            .edit()
            .putString(DirectDisplayPreferenceStore.RESOLUTION_KEY, "1920 by 1080")
            .putString(DirectDisplayPreferenceStore.FPS_KEY, "120")
            .putInt(DirectDisplayPreferenceStore.BITRATE_KBPS_KEY, 25_500)
            .putBoolean(DirectDisplayPreferenceStore.AUDIO_FX_KEY, true)
            .commit()

        val settings = store.read()

        assertEquals(1280, settings.width)
        assertEquals(720, settings.height)
        assertEquals(120L, settings.frameRateNumerator)
        assertEquals(1L, settings.frameRateDenominator)
        assertEquals(25_500, settings.bitrateKbps)
        assertTrue(settings.enableAudioFx)
    }

    /** Noncanonical, out-of-range, and non-allowlisted dimensions use the default resolution. */
    @Test
    fun resolutionRequiresCanonicalProtocolBounds() {
        val invalidValues =
            listOf(
                " 1280x720",
                "01280x720",
                "1280X720",
                "319x240",
                "320x239",
                "320x240",
                "3440x1440",
                "16385x720",
                "1280x16385",
            )
        for (value in invalidValues) {
            preferences
                .edit()
                .putString(DirectDisplayPreferenceStore.RESOLUTION_KEY, value)
                .commit()

            val settings = store.read()
            assertEquals("width for $value", 1280, settings.width)
            assertEquals("height for $value", 720, settings.height)
        }
    }

    /** Malformed and non-allowlisted FPS text falls back independently to 60 fps. */
    @Test
    fun frameRateRequiresFiniteProductRange() {
        preferences
            .edit()
            .putString(DirectDisplayPreferenceStore.RESOLUTION_KEY, "1920x1080")
            .putInt(DirectDisplayPreferenceStore.BITRATE_KBPS_KEY, 20_500)
            .commit()
        val invalidValues =
            listOf(
                "",
                " 60",
                "0",
                "-1",
                "0.999",
                "59.94",
                "60.0",
                "1000.001",
                "NaN",
                "Infinity",
                "59,94",
            )
        for (value in invalidValues) {
            preferences
                .edit()
                .putString(DirectDisplayPreferenceStore.FPS_KEY, value)
                .commit()

            val settings = store.read()
            assertEquals("numerator for $value", 60L, settings.frameRateNumerator)
            assertEquals("denominator for $value", 1L, settings.frameRateDenominator)
            assertEquals("bitrate for $value", 20_500, settings.bitrateKbps)
        }
    }

    /** Missing, incorrectly typed, and out-of-slider bitrates use the current shape's policy. */
    @Test
    fun invalidBitrateUsesRecommendationForOtherValidFields() {
        preferences
            .edit()
            .putString(DirectDisplayPreferenceStore.RESOLUTION_KEY, "1920x1080")
            .putString(DirectDisplayPreferenceStore.FPS_KEY, "60")
            .putInt(DirectDisplayPreferenceStore.BITRATE_KBPS_KEY, 499)
            .commit()
        assertEquals(20_000, store.read().bitrateKbps)

        preferences
            .edit()
            .putInt(DirectDisplayPreferenceStore.BITRATE_KBPS_KEY, 300_001)
            .commit()
        assertEquals(20_000, store.read().bitrateKbps)

        preferences
            .edit()
            .putString(DirectDisplayPreferenceStore.BITRATE_KBPS_KEY, "20000")
            .commit()
        assertEquals(20_000, store.read().bitrateKbps)
    }

    /** Wrong SharedPreferences types are isolated per field instead of failing stream creation. */
    @Test
    fun wrongStoredTypesFallBackPerField() {
        preferences
            .edit()
            .putBoolean(DirectDisplayPreferenceStore.RESOLUTION_KEY, true)
            .putInt(DirectDisplayPreferenceStore.FPS_KEY, 120)
            .putString(DirectDisplayPreferenceStore.BITRATE_KBPS_KEY, "30000")
            .putString(DirectDisplayPreferenceStore.AUDIO_FX_KEY, "true")
            .commit()

        val settings = store.read()

        assertEquals(1280, settings.width)
        assertEquals(720, settings.height)
        assertEquals(60L, settings.frameRateNumerator)
        assertEquals(1L, settings.frameRateDenominator)
        assertEquals(10_000, settings.bitrateKbps)
        assertFalse(settings.enableAudioFx)
    }

    /** Pending ListPreference values drive bitrate policy before AndroidX persists them. */
    @Test
    fun pendingCandidatesUpdateRecommendedBitrate() {
        preferences
            .edit()
            .putString(DirectDisplayPreferenceStore.RESOLUTION_KEY, "1280x720")
            .putString(DirectDisplayPreferenceStore.FPS_KEY, "60")
            .putInt(DirectDisplayPreferenceStore.BITRATE_KBPS_KEY, 7_500)
            .commit()

        assertEquals(
            20_000,
            store.updateRecommendedBitrate(resolution = "1920x1080"),
        )
        assertEquals(
            20_000,
            preferences.getInt(DirectDisplayPreferenceStore.BITRATE_KBPS_KEY, 0),
        )
        assertEquals(
            14_000,
            store.updateRecommendedBitrate(fps = "120"),
        )
        assertEquals(
            14_000,
            preferences.getInt(DirectDisplayPreferenceStore.BITRATE_KBPS_KEY, 0),
        )
    }

    /** One invalid pending candidate does not replace the other stored media dimension. */
    @Test
    fun invalidPendingCandidateFallsBackIndependently() {
        preferences
            .edit()
            .putString(DirectDisplayPreferenceStore.RESOLUTION_KEY, "1920x1080")
            .putString(DirectDisplayPreferenceStore.FPS_KEY, "120")
            .commit()

        assertEquals(
            14_000,
            store.updateRecommendedBitrate(resolution = "invalid"),
        )
        assertEquals(
            20_000,
            store.updateRecommendedBitrate(fps = "invalid"),
        )
    }

    /** An active legacy profile cannot shadow the base settings used by Direct Display. */
    @Test
    fun activeLegacyProfileCannotOverrideDirectDisplaySettings() {
        preferences
            .edit()
            .putString(DirectDisplayPreferenceStore.RESOLUTION_KEY, "1280x720")
            .putString(DirectDisplayPreferenceStore.FPS_KEY, "60")
            .putInt(DirectDisplayPreferenceStore.BITRATE_KBPS_KEY, 10_500)
            .putBoolean(DirectDisplayPreferenceStore.AUDIO_FX_KEY, false)
            .commit()
        val profile =
            SettingsProfile(
                UUID.randomUUID(),
                "Legacy overlay",
                1L,
                1L,
                mapOf(
                    DirectDisplayPreferenceStore.RESOLUTION_KEY to "1920x1080",
                    DirectDisplayPreferenceStore.FPS_KEY to "120",
                    DirectDisplayPreferenceStore.BITRATE_KBPS_KEY to 30_000,
                    DirectDisplayPreferenceStore.AUDIO_FX_KEY to true,
                ),
            )
        val profiles = ProfilesManager.getInstance()
        profiles.add(profile)
        profiles.setActive(profile.uuid)
        try {
            val settings = store.read()

            assertEquals(1280, settings.width)
            assertEquals(720, settings.height)
            assertEquals(60L, settings.frameRateNumerator)
            assertEquals(10_500, settings.bitrateKbps)
            assertFalse(settings.enableAudioFx)
        } finally {
            profiles.setActive(null)
            profiles.delete(profile.uuid)
        }
    }

    /** The typed store owns the exact keys declared by the minimal settings UI. */
    @Test
    fun keysRemainStableAtTheSettingsBoundary() {
        assertEquals("list_resolution", DirectDisplayPreferenceStore.RESOLUTION_KEY)
        assertEquals("list_fps", DirectDisplayPreferenceStore.FPS_KEY)
        assertEquals("seekbar_bitrate_kbps", DirectDisplayPreferenceStore.BITRATE_KBPS_KEY)
        assertEquals("checkbox_enable_audiofx", DirectDisplayPreferenceStore.AUDIO_FX_KEY)
        assertEquals("checkbox_enable_microphone", DirectDisplayPreferenceStore.MIC_ENABLED_KEY)
        assertEquals("list_mic_bitrate", DirectDisplayPreferenceStore.MIC_BITRATE_KEY)
    }
}
