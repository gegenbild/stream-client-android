package com.limelight

import android.Manifest
import android.content.ComponentName
import android.app.Application
import android.content.Context
import android.content.pm.PackageManager
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** Verifies that the installed single product does not register retired Android components. */
@RunWith(RobolectricTestRunner::class)
@Config(
    sdk = [33],
    application = Application::class,
)
class ProductManifestBoundaryTest {
    /** Only the screen-streaming UI and its retained settings support are registered. */
    @Test
    fun manifestExcludesLegacyShellComponents() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val packageInfo =
            context.packageManager.getPackageInfo(
                context.packageName,
                PackageManager.GET_ACTIVITIES or
                    PackageManager.GET_SERVICES or
                    PackageManager.GET_PROVIDERS,
            )
        val declaredComponents =
            buildSet {
                packageInfo.activities.orEmpty().mapTo(this) { it.name }
                packageInfo.services.orEmpty().mapTo(this) { it.name }
                packageInfo.providers.orEmpty().mapTo(this) { it.name }
            }

        assertEquals(emptySet<String>(), declaredComponents.intersect(LEGACY_COMPONENTS))
        assertTrue(declaredComponents.containsAll(REQUIRED_PRODUCT_COMPONENTS))
    }

    @Test
    fun classicStreamImplementationsAreAbsentFromTheApp() {
        val loader = requireNotNull(javaClass.classLoader)
        for (name in listOf("com.limelight.Game", "com.limelight.nvstream.http.NvHTTP", "com.limelight.nvstream.jni.MoonBridge")) {
            assertThrows(ClassNotFoundException::class.java) { Class.forName(name, false, loader) }
        }
    }

    /** The optional key filter is discoverable only through Android's signature bind permission. */
    @Test
    fun accessibilityKeyboardServiceHasSystemOnlyBinding() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val info =
            context.packageManager.getServiceInfo(
                ComponentName(context, KeyboardAccessibilityService::class.java),
                PackageManager.GET_META_DATA,
            )

        assertTrue(info.exported)
        assertEquals(Manifest.permission.BIND_ACCESSIBILITY_SERVICE, info.permission)
        assertEquals(
            R.xml.keyboard_accessibility_service,
            info.metaData.getInt("android.accessibilityservice"),
        )
    }

    /** The installed product requests only transport, capture, microphone, and platform guard permissions. */
    @Test
    fun manifestExposesOnlyProductPermissionsAndNoLegacyHardwareRequirements() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val packageInfo =
            context.packageManager.getPackageInfo(
                context.packageName,
                PackageManager.GET_PERMISSIONS or PackageManager.GET_CONFIGURATIONS,
            )
        val permissions = packageInfo.requestedPermissions.orEmpty().toSet()
        assertTrue(permissions.contains(Manifest.permission.INTERNET))
        assertTrue(permissions.contains(Manifest.permission.CAMERA))
        assertTrue(
            permissions.all { permission ->
                permission == Manifest.permission.INTERNET ||
                    permission == Manifest.permission.ACCESS_NETWORK_STATE ||
                    permission == Manifest.permission.CAMERA ||
                    permission == Manifest.permission.RECORD_AUDIO ||
                    permission.endsWith(DYNAMIC_RECEIVER_PERMISSION_SUFFIX)
            },
        )
        val features = packageInfo.reqFeatures.orEmpty().filter { it.name != null }
        assertTrue(
            features.all { feature ->
                requireNotNull(feature.name) in OPTIONAL_PRODUCT_FEATURES &&
                    feature.flags and android.content.pm.FeatureInfo.FLAG_REQUIRED == 0
            },
        )
    }

    private companion object {
        val LEGACY_COMPONENTS =
            setOf(
                "com.limelight.PcView",
                "com.limelight.AppView",
                "com.limelight.Game",
                "com.limelight.ProfilesActivity",
                "com.limelight.EditProfileActivity",
                "com.limelight.utils.ExternalDisplayControlActivity",
                "com.limelight.discovery.DiscoveryService",
                "com.limelight.computers.ComputerManagerService",
                "com.limelight.binding.input.driver.UsbDriverService",
                "com.limelight.HelpActivity",
                "com.limelight.DebugInfoActivity",
                "androidx.core.content.FileProvider",
            )

        val REQUIRED_PRODUCT_COMPONENTS =
            setOf(
                PairingInvitationActivity::class.java.name,
                PairingInvitationReviewActivity::class.java.name,
                PairedQuicHostsActivity::class.java.name,
                SecurePairingCaptureActivity::class.java.name,
                DirectDisplayStreamActivity::class.java.name,
                "com.limelight.preferences.StreamSettings",
                KeyboardAccessibilityService::class.java.name,
            )

        const val DYNAMIC_RECEIVER_PERMISSION_SUFFIX =
            ".DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"

        val OPTIONAL_PRODUCT_FEATURES =
            setOf(
                "android.hardware.camera",
                "android.hardware.camera.front",
                "android.hardware.camera.autofocus",
                "android.hardware.camera.flash",
            )
    }
}
