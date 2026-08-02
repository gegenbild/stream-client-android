package com.limelight

import android.Manifest
import android.app.Application
import android.content.Context
import android.content.pm.PackageManager
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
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

    /** The installed product requests only network transport and Android's generated guard. */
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
        assertTrue(
            permissions.all { permission ->
                permission == Manifest.permission.INTERNET ||
                    permission.endsWith(DYNAMIC_RECEIVER_PERMISSION_SUFFIX)
            },
        )
        assertEquals(emptySet<String>(), packageInfo.reqFeatures.orEmpty().mapNotNull { it.name }.toSet())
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
                "com.limelight.KeyboardAccessibilityService",
                HelpActivity::class.java.name,
                DebugInfoActivity::class.java.name,
                "androidx.core.content.FileProvider",
            )

        val REQUIRED_PRODUCT_COMPONENTS =
            setOf(
                PairingInvitationActivity::class.java.name,
                PairingInvitationReviewActivity::class.java.name,
                PairedQuicHostsActivity::class.java.name,
                DirectDisplayStreamActivity::class.java.name,
                "com.limelight.preferences.StreamSettings",
            )

        const val DYNAMIC_RECEIVER_PERMISSION_SUFFIX =
            ".DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"
    }
}
